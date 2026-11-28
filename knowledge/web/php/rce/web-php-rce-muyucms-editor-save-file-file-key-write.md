---
id: web-php-rce-muyucms-editor-save-file-file-key-write
title: MuYuCMS 后台 editor save_file：file_key 只是 md5(路径+mtime) 可预测，配 create_node 空文件实现任意位置写 WebShell
type: scenario
domain: web
path: web/php/rce
technique: muyucms-editor-save-file-predictable-file-key-write
aliases:
- MuYuCMS 任意文件写入
- editor save_file
- file_key 可预测
- getFileKey md5
- create_node 写马
- 木鱼CMS 后台写马
tags:
- php
- cms
- muyucms
- file-write
- webshell
- authenticated
- md5
- file-upload
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:16:58+08:00'
  notes: 已对照原文与18张图核对：图03 save_file/checkFileKey/setFileContent 调用、图05 checkFileKey 直接比较 getFileKey、图06 getFileKey=md5(dealPath(file_path).filemtime)、图07 poc 复算得 8dc990c5122720fa63dd8e980cb22d38、图08 请求 file_key 与该值一致且 file_content=<?php+phpinfo();+...>、图09 s.php 0KB→1KB 均吻合。已修正正文：mtime 获取改为原文做法（同机 poc.php/控制器新增方法）并删除无依据的『目录列表取 mtime』。原文未给 MuYuCMS 版本，未设 versions；dedup 与 lmxcms/CmsEasy 等 related 不同链；dup-scan 无本卡 pair。未实际复现写文件。
---

## 一句话结论

MuYuCMS 后台 editor 的 `save_file` 在写文件前用 `file_key` 做校验，但该 key 只是 `md5(dealPath(file_path) . filemtime(file_path))`，不含任何秘密；绝对路径可从模板在线编辑的目录树直接看到、mtime 可用同机文件属性/创建时间窗口或 Web 可达文件的 HTTP `Last-Modified` 取得，攻击者复算后即可在后台会话中向任意可写路径写入任意内容；再配合前篇 editor 的 `create_node` 先创建空文件，就能在 Web 目录写入 PHP 内容形成 WebShell。

## 原理

- **写入函数与校验**：`save_file($file_path,$file_key,$file_content='')` 只有在 `File::checkFileKey($file_path,$file_key)` 为真且 `File::setFileContent($file_path,$file_content)` 成功时才写盘；`checkFileKey` 直接比较传入 `file_key` 与 `getFileKey($file_path)` 的返回值。
- **file_key 不是秘密**：`getFileKey` 对路径做 `dealPath` 归一化后，返回 `md5(file_path . filemtime(file_path))`；签名材料只有路径与文件修改时间。路径在模板在线编辑页面/目录树中明文显示（原文显示 `F:/phpStudy/PHPtutorial` 等绝对路径）；原文在与站点同机的 Windows 环境用 poc.php 以 `filemtime` 本地复算 key，或在当前控制器新增方法直接调用 `getFileKey` 取值；mtime 也可按文件创建时间的秒级窗口枚举，或取 Web 可达文件的 HTTP `Last-Modified`。因此它只是“文件是否被外部修改”的完整性校验，被错当成写权限控制。
- **setFileContent 的前置条件**：该函数先 `is_file` 再 `is_writable`，然后 `fopen($file_path,'w')` + `fwrite`，不会创建新文件。前篇 editor 的 `create_node` 可以在任意位置创建空文件，正好补齐“让目标文件存在”这一步：先创建 0 字节的 `s.php`，再用 `save_file` 写入 PHP 代码。
- **绝对路径来源**：原文补充的第一个缺口是上传所需绝对路径——正常使用模板在线编辑功能时，界面/接口就会展示当前工作目录（`F:/phpStudy/PHPtutorial` 及 `custom`、`home_temp`、`member_temp` 等子目录），不需要额外信息泄露漏洞。
- **为什么成立**：校验值与客户端可控材料线性相关，且 `create_node` 让攻击者能决定文件的初始 mtime；服务端没有把 editor 的写操作限制在模板目录内，最终形成任意位置、任意内容的文件写入。

## 触发条件

- 已登录 MuYuCMS 后台并拥有管理员会话；editor 模块（`/editor/index.php`）可访问。
- 目标路径已存在且 Web 进程可写；不存在时先用 editor 的 `create_node` 创建空文件。
- 已知目标文件的绝对路径与 mtime（绝对路径可从模板在线编辑界面获得；mtime 可用同机文件属性、创建时间窗口或 Web 可达文件的 `Last-Modified`）。
- 写入的 PHP 文件落在 Web 可访问目录，或能覆盖可被包含/执行的文件。

## 利用步骤

1. 后台进入“模板管理 → 模板列表 → 在线编辑”，从目录树记下目标绝对路径（原文 `F:/phpStudy/PHPtutorial/WWW/MuYuCMS-master/template/...`）。
2. 用 editor 的 `create_node` 在目标位置创建空文件（前篇链）；原文创建后文件列表出现 0KB 的 `s.php`。
3. 计算 `file_key = md5(dealPath(file_path) . filemtime(file_path))`。原文因路径无需额外归一化，直接 `md5(file_path . filemtime(file_path))` 即与 `File::getFileKey` 结果一致；mtime 未知时可按文件创建时间窗口枚举，或在当前控制器新增方法调用 `getFileKey` 直接取值。
4. 带后台 Cookie 发送写文件请求：`/editor/index.php?a=save_file&file_path=<绝对路径>&file_key=<md5>&file_content=<PHP 代码>`；成功时响应 `{"msg":"success", ...}` 并返回新的 `file_key`。
5. 访问写入的 PHP 文件验证执行；原文向 `s.php` 写入 `<?php phpinfo();?>`，文件从 0KB 变为 1KB。

## PoC

```http
GET /editor/index.php?a=save_file&file_path=F:/phpStudy/PHPtutorial/WWW/MuYuCMS-master/template/../s.php&file_key=<md5(路径+mtime)>&file_content=%3C%3Fphp%20phpinfo()%3B%3F%3E HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
```

```text
响应：{"msg":"success","error_no":0,"data":{"file_key":"<写入后的新 key>"}}
```

`file_key` 随路径与 mtime 变化，必须按目标实际值计算，不能照抄示例。

## 变体与关联

- 若无法使用 `create_node`，`save_file` 仍可覆盖任何已存在且可写的文件（模板、配置、已有脚本），做内容注入或写马。
- `dealPath` 若做路径归一化（如斜杠/相对路径处理），离线计算 key 时需复现同一规则；否则可用页面上显示的实际绝对路径。
- 同类“后台模板/文件编辑写马”但无 file_key 校验的链：[[web-php-rce-lmxcms-template-edit-dir-traversal-file-write]]、[[web-php-rce-cmseasy-cve-2021-42643-template-save-file-write]]、[[web-php-rce-kitecms-template-fileedit-path-traversal-write-read]]；本卡的独特点是“完整性 key 可预测 + create_node 空文件补齐存在性”。
- 同一 editor 模块的任意目录遍历见 [[web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal]]。

## 检测与防御

- **收敛入口**：editor 模块只对必要管理员开放，限制 `save_file`/`create_node` 的路径到模板目录白名单，服务端做 `realpath` 后校验前缀。
- **不要用可预测值做授权**：写操作必须依赖服务端会话权限与不可伪造的 CSRF/签名，而不是 `md5(路径+mtime)` 这种攻击者可计算的“校验”。
- **检测**：审计后台 `a=save_file`/`a=create_node` 调用日志与 0KB→有内容的 PHP 文件变化；监控 Web 目录新增/修改 PHP 文件与 `phpinfo()` 等测试代码特征；对模板目录禁用 PHP 执行。
- **响应**：发现异常写文件立即隔离 WebShell、回收管理员会话并排查同源 CMS 的其他实例。
