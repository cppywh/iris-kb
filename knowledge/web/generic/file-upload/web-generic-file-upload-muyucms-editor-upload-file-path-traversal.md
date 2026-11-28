---
id: web-generic-file-upload-muyucms-editor-upload-file-path-traversal
title: MuYuCMS 后台 editor upload_file：path 参数直拼上传目录，改包成 template/../ 把 PHP 文件传出模板目录
type: scenario
domain: web
path: web/generic/file-upload
technique: muyucms-editor-upload-file-path-param-traversal
aliases:
- MuYuCMS 任意文件上传
- 木鱼CMS editor 上传
- upload_file path 参数
- 模板在线编辑上传接口
- template 回跳上传
tags:
- php
- cms
- muyucms
- file-upload
- path-traversal
- webshell
- authenticated
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:00:00+08:00'
  notes: 已对照原文核对：图22 upload_file源码（path参数直拼、字段名含/时加PATHINFO_DIRNAME）、图23正常表单、图24改包path=template/../、图25响应上传完成。原文未展示落点访问执行，confidence medium合理；dedup_review对比dir_list/save_file非同链成立；dup-scan无本卡pair。原文未给版本，未设versions；未执行PoC。
---

## 一句话结论

MuYuCMS 的 editor 模块另有一个独立的 `upload_file` 上传接口，目标目录完全由请求里的 `path` 参数决定，函数内没有任何扩展名/目录白名单；登录后台后把正常模板上传请求的 `path` 从模板目录改成 `template/../`，上传的 PHP 文件就会落在模板目录之外（站点根等位置），响应「上传文件已完成」，形成任意路径文件上传。

## 原理

- **接口代码**：`upload_file($path)` 先检查 `count($_FILES)`，然后遍历上传字段：若字段名包含 `/`，目标目录取 `$path . '/' . pathinfo($key, PATHINFO_DIRNAME)`，否则直接用 `$path`；最后调用 `File::uploadFile($new_path, $file)` 落盘。`path` 来自请求参数，代码没有 `realpath`、前缀校验或扩展名检查。
- **正常用法与绕过**：模板在线编辑器调用该接口时把 `path` 设为当前模板绝对目录（原文表单 action 即 `a=upload_file&path=F:/.../MuYuCMS-master/template/`）；editor 对模板目录的「限制」只体现在前端/调用方拼好的路径上。拦截请求把 `path` 改成 `.../template/../`，文件系统解析后目标变为站点根，即绕出模板目录。
- **为什么能写脚本**：`upload_file` 内部只做目录拼接与 `File::uploadFile`，没有对上传文件后缀做白名单；只要原始文件名是 `.php`，落盘后即为可请求执行的脚本。原文用改包方式上传并得到 `{"msg":"上传文件已完成","error_no":0,"data":{"error_list":[]}}`。
- **与同模块写链的区别**：`save_file` 需要已存在文件并用可预测 `file_key` 校验，`create_node` 只能建空文件；`upload_file` 是一次请求直接写入带内容的新文件，不依赖 `file_key`，是更直接的上传原语。
- **影响边界**：可写入 Web 进程有写权限的任意目录；落到 Web 根或任意可访问子目录即可获得 WebShell。原文只展示了上传完成响应，未展示对该文件的访问执行，故本卡置信度标为 medium。

## 触发条件

- 已登录 MuYuCMS 后台，editor 模块（`/editor/index.php`）可访问。
- 目标目录对 Web 进程可写，且位于 Web 可访问并可解析 PHP 的范围。
- 能截获并修改模板在线编辑器的上传请求（或直接构造 multipart 请求）。
- 上传字段保留原始文件名（`File::uploadFile` 以原名落盘）。

## 利用步骤

1. 后台进入模板在线编辑，打开任意上传按钮，抓取 `POST /editor/index.php?a=upload_file&path=<模板目录>` 的 multipart 请求。
2. 把 `path` 改为 `<模板目录>/../`（或更多层 `../` 指向站点根），文件字段保留 `filename="shell.php"`、内容为 PHP 代码。
3. 放行请求，确认响应 `{"msg":"上传文件已完成","error_no":0,...}`。
4. 访问 `http://target/shell.php`（落点按 `path` 计算）验证执行；若文件名被改写，从响应或目录列表确认实际名称。
5. 结合 editor 的 `dir_list` 先确认可写目录与绝对路径。

## PoC

```http
POST /editor/index.php?a=upload_file&path=F:/phpStudy/PHPTutorial/WWW/MuYuCMS-master/template/../ HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="shell.php"
Content-Type: application/octet-stream

<?php phpinfo(); ?>
------X--
```

```text
响应：{"msg":"上传文件已完成","error_no":0,"data":{"error_list":[]}}
落点：F:/phpStudy/PHPTutorial/WWW/MuYuCMS-master/shell.php
```

`path` 的层级按目标实际模板目录调整；Windows 下反斜杠同样可尝试。

## 变体与关联

- 字段名含 `/` 时，目标目录会再拼上字段名的目录部分（`pathinfo($key, PATHINFO_DIRNAME)`），可用来在上传时顺便选择子目录。
- `path` 可指向任意可写目录（如 `public/upload/`、模板子目录、其他站点目录），不限于站点根。
- 同 CMS upload 面：[[web-generic-file-upload-muyucms-plugin-template-zip-unzip-webshell]]（插件/模板 ZIP 解压落马）、[[web-php-rce-muyucms-editor-save-file-file-key-write]]（save_file + create_node 写已存在文件）、[[web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal]]（dir_list 提供可写目录绝对路径）。
- 同类「上传接口 path 参数穿越」：[[web-generic-file-upload-icpas-uploadjson-path-traversal-arbitrary-write]]、[[web-generic-file-upload-roothub-custompath-traversal-no-extension]]、[[web-generic-file-upload-template-relative-path-original-filename-arbitrary-write]]；本卡的特点是路径参数叫 `path` 且与目录浏览/编辑接口共用 editor 模块。

## 检测与防御

- **服务端**：上传目标目录不接受客户端参数，由服务端按当前模板/用户上下文决定；确需传入时先 `realpath` 并校验前缀必须位于模板目录内。
- **上传校验**：对文件扩展名与内容做白名单校验，上传目录禁止脚本解析，或移到 Web 根之外。
- **权限**：editor 模块仅授予必要管理员，上传功能加 CSRF 防护。
- **检测**：审计 `a=upload_file` 请求中 `path` 含 `..`、盘符或与模板目录不符的记录；监控模板目录之外（尤其站点根）新增 PHP 文件与随后访问。
- **响应**：隔离上传的脚本，排查同会话的 `get_file`/`save_file`/`delete_node` 调用，轮换后台凭据。
