---
id: web-generic-file-inclusion-muyucms-editor-get-file-arbitrary-read
title: MuYuCMS 后台 editor get_file 任意文件读取：file_path 只过不可编辑后缀黑名单后直接回显文件内容
type: scenario
domain: web
path: web/generic/file-inclusion
technique: muyucms-editor-get-file-content-arbitrary-read
aliases:
- MuYuCMS 任意文件读取
- 木鱼CMS get_file
- editor get_file 读源码
- file_path 回显
- 模板在线编辑读取文件
tags:
- php
- cms
- muyucms
- arbitrary-file-read
- path-traversal
- source-disclosure
- authenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T09:59:56+08:00'
  notes: 已对照原文核对：图12 get_file源码（unable_suffix黑名单后File::getFileContent、img_suffix走base64）、图13请求/响应读取1.php源码；原文实测路径为 template/../../1.php（PoC与原理已修正为两级）。sink为文件内容读取，与dir_list/save_file非同链，dedup_review成立；dup-scan无本卡pair。原文未给版本，未设versions；未执行PoC。
---

## 一句话结论

MuYuCMS 后台 editor 的 `get_file` 把请求里的 `file_path` 直接交给 `File::getFileContent` 读取，只用一个「不可编辑后缀」黑名单拦掉少数扩展名，php 等源码文件不在黑名单内；登录后台后在 `file_path` 里用 `template/../../` 或绝对路径指向任意可读文件，响应就会把文件内容原样渲染进编辑器（原文读取到另一 PHP 文件的完整源码）。

## 原理

- **读取流程**：`get_file($file_path)` 先 `File::getFileInfo($file_path)` 取文件信息，然后判断 `isset($file_info['extension']) && strripos(Config::get('app.unable_suffix'), $file_info['extension']) !== false`，命中则只回显「该文件不可编辑」并退出；未命中就直接 `File::getFileContent($file_path)` 读取全文，图片后缀走 base64 输出，其余类型把 `file_content`、`file_path`、`file_key` 传给 `file_content` 视图渲染。
- **为什么能任意读**：`file_path` 来自客户端，代码没有 `basename`、`realpath` 或目录前缀校验；唯一的限制是「扩展名不能出现在 `app.unable_suffix` 里」，而该配置只是编辑器自身的不可编辑类型（二进制/模板备份等），php 脚本不在其中。安全检查被放在了「哪些文件不允许编辑」而不是「哪些文件允许被此会话读取」上。
- **与目录遍历的分工**：editor 的 `dir_list` 负责枚举目录树并给出绝对路径（见关联卡），`get_file` 拿到路径后读取内容；原文请求在绝对路径中插入 `template/../../` 指向上级目录的 `1.php`，响应即为该文件的 `<?php` 源码。
- **影响**：可读取 Web 进程有读权限的任意文件，典型目标是 `config/database.php`、`.env`、安装配置、备份/日志与其他站点源码，从中取得数据库口令、密钥等，进一步接管数据库或后台。
- **与写链的区别**：同一模块的 `save_file` 是写，本卡是读；`get_file` 的扩展名黑名单与 `save_file` 的 `file_key` 校验是两套独立逻辑，读成功不意味着能写。

## 触发条件

- 已登录 MuYuCMS 后台，editor 模块（`/editor/index.php`）可访问。
- 目标文件对 Web 进程可读，且扩展名不在 `app.unable_suffix` 黑名单中（php、conf、ini、json、日志、备份等通常都不在）。
- 已知目标绝对路径或可用相对穿越（可先用 `dir_list` 枚举，或按常见部署路径猜测）。

## 利用步骤

1. 进入「模板管理 → 模板列表 → 在线编辑」，抓取打开文件的请求或直接构造 `GET /editor/index.php?a=get_file&file_path=<路径>`。
2. `file_path` 写目标绝对路径；若入口存在模板目录限制，保留 `template` 段并用 `../` 回跳，如 `F:/.../MuYuCMS-master/template/../config/database.php`。
3. 观察响应中的 `file_content` 视图或 `<pre>` 内容，即为目标文件源码/文本。
4. 若提示「该文件不可编辑」，说明命中后缀黑名单，换同内容的非受限扩展名（`.bak`、`.old`、`.txt`、日志、备份文件）或改读其他文件。
5. 用读到的数据库凭据、密钥横向利用；读源码还能定位其他接口的鉴权与参数。

## PoC

```http
GET /editor/index.php?a=get_file&file_path=F:/phpStudy/PHPTutorial/WWW/MuYuCMS-master/template/../../1.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
X-Requested-With: XMLHttpRequest
```

```text
响应（节选，file_content 视图内为源码）：
<pre id="file_area">... &lt;?php ... </pre>
```

读配置文件时把文件名换成 `config/database.php`、`.env` 等，按实际目录层级增减 `../`；Windows 目标可直接给盘符绝对路径。

## 变体与关联

- 路径形态：绝对路径、`template/../` 相对回跳、多层 `../` 均可按目标目录结构尝试；与 `dir_list` 一样，editor 模块对路径的处理不依赖 `realpath`。
- 读取目标：数据库配置、`.env`、`composer.json`、日志文件、备份 zip/sql、同机其他站点源码；读源码后再找其他未授权接口。
- 同 CMS 的目录枚举与写文件链：[[web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal]]（`dir_list` 列全盘目录）、[[web-php-rce-muyucms-editor-save-file-file-key-write]]（`save_file` + `create_node` 任意写 WebShell）、[[web-generic-file-inclusion-muyucms-admin-three-endpoints-arbitrary-delete]]（后台三处删除）。
- 同类「后台模板编辑读取」：[[web-generic-file-inclusion-jfinalcms-template-controller-traversal-read-write-delete]]、[[web-generic-file-inclusion-ofcms-template-read-write-path-traversal]]；本卡的区别是读取前只有一个不可编辑后缀黑名单。

## 检测与防御

- **服务端**：把 `file_path` 限制在模板目录白名单内，先拼绝对路径再 `realpath` 校验前缀，拒绝 `..` 与绝对路径；编辑器只应能打开当前模板的文件。
- **权限**：editor 模块仅授予必要管理员；对读取接口按会话限定可访问模板根。
- **检测**：审计 `a=get_file` 请求中 `file_path` 的 `..`、盘符与 `config`、`.env` 等目标；监控同一后台会话短时间读取多个目录外文件的序列。
- **响应**：发现读取后轮换数据库口令与密钥，排查是否已利用读到的凭据登录数据库或其他系统。
