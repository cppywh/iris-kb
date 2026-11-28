---
id: web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal
title: MuYuCMS 后台 editor dir_list：dir_path 不校验导致任意目录遍历，模板在线编辑改包列出全盘
type: scenario
domain: web
path: web/generic/file-inclusion
technique: muyucms-editor-dir-list-arbitrary-directory-traversal
aliases:
- MuYuCMS dir_list
- 任意目录遍历
- 模板在线编辑 改包
- dir_path 不校验
- 木鱼CMS 目录遍历
tags:
- php
- cms
- muyucms
- path-traversal
- directory-listing
- authenticated
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:17:00+08:00'
  notes: 已对照原文与图核对：图10 dir_list 仅在 empty(dir_path) 时取 UserAuth::getLimitDir() 并直接 Jstree::getDir()、图11/12 不传参返回受限目录/传参返回更大目录树 JSON（text/id 为绝对路径、type folder/file）、图13-16 在线编辑流程第三次请求 a=dir_list 改 dir_path、图17/18 正常返回与修改后全盘目录树均吻合。卡片按任意目录遍历/列举描述，未夸大为文件内容读取（原文称任意文件读取）。原文未给版本，未设 versions；dedup 与 wuzhicms/bosscms 等 related；dup-scan 无本卡 pair。
---

## 一句话结论

MuYuCMS 后台 editor 的 `dir_list` 只在不传 `dir_path` 时用 `UserAuth::getLimitDir()` 限定可访问目录；请求一旦携带 `dir_path`，该值不经归一化或白名单就直接交给 `Jstree::getDir()` 列目录。登录后台后，在模板在线编辑流程中拦截第三次 `dir_list` 请求并替换 `dir_path`，即可拿到任意目录的 JSON 树（原文从模板目录一路列到 `C:/D:/F:/` 盘根）。

## 原理

- **代码分支**：`dir_list($dir_path='')` 中，`$dir_path` 为空时才取 `UserAuth::getLimitDir()`（当前用户被限制的目录）；仍为空则返回“该用户没有可访问文件”；否则直接 `CommonFun::arrJson2Json(Jstree::getDir($dir_path))` 返回目录树。对客户端传入的 `dir_path` 没有 `realpath`、前缀校验或 `..` 过滤。
- **原设计用途**：editor 模块的模板在线编辑界面靠该接口逐层展开目录树，前端会按用户操作发送目录路径。服务端完全信任这个路径，于是“前端传什么就列什么”。
- **为什么能实战利用**：在线编辑流程会连发多次请求，第三次就是 `dir_list`。在浏览器代理/拦截工具里把该请求的 `dir_path` 改成目标路径（绝对路径或 `../` 相对路径）再放行，响应就是目标目录的 JSON 列表；也可以直接带管理员 Cookie 调用 `/editor/index.php?a=dir_list&dir_path=...`。
- **影响边界**：原文称“任意文件读取”，实际展示的返回是目录树 JSON（目录名、文件名、绝对路径 id、folder/file 类型）；拿到的是任意目录枚举与路径泄露。要读取文件内容还需结合 editor 的读取功能或其他文件读取原语，本卡按“任意目录遍历/列举”描述，不把目录列举夸大为任意文件内容读取。
- **与写链的关系**：同一模块的 `save_file` 需要目标绝对路径与文件存在性，`dir_list` 正好提供绝对路径枚举，两者可组合成“先枚举、再写马”。

## 触发条件

- 已登录 MuYuCMS 后台，拥有可访问 editor 模块的管理员会话。
- 能截获并修改模板在线编辑流程中的 `dir_list` 请求，或能直接带 Cookie 请求 `/editor/index.php?a=dir_list`。
- 目标目录对 Web 进程可读（列目录权限）。

## 利用步骤

1. 后台进入“模板管理 → 模板列表 → 在线编辑”，打开浏览器代理或拦截工具。
2. 依次放行前两次请求，拦截第三次 `GET /editor/index.php?a=dir_list&dir_path=<模板目录>`。
3. 将 `dir_path` 改为目标，如站点上级目录 `F:/phpStudy/PHPtutorial/WWW/MuYuCMS-master/template/../`，或盘根 `C:/`、`D:/`、`F:/`，放行。
4. 从 JSON 响应读取 `id`（绝对路径）、`text`（文件名）、`type`（folder/file）等字段，逐层展开目标目录。
5. 直接构造请求也可复现：带后台 Cookie 访问 `/editor/index.php?a=dir_list&dir_path=<任意路径>`。

## PoC

```http
GET /editor/index.php?a=dir_list&dir_path=F:/phpStudy/PHPtutorial/WWW/MuYuCMS-master/template/../ HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
X-Requested-With: XMLHttpRequest
```

```text
响应（节选）：
[{"text":"template","children":true,"id":"F:/phpStudy/PHPtutorial/WWW/MuYuCMS-master/template","type":"folder",...}]
```

把 `dir_path` 换成 `C:/`、`D:/`、`F:/` 等即可列出盘根；不传 `dir_path` 时返回的是被 `getLimitDir()` 限制的目录，可作为对照。

## 变体与关联

- 同模块写链：`dir_list` 提供绝对路径，`create_node` 创建空文件、`save_file` 以可预测 `file_key` 写入内容，见 [[web-php-rce-muyucms-editor-save-file-file-key-write]]。
- 同类后台目录遍历：[[web-generic-file-inclusion-bosscms-ueditor-listfile-folder-traversal]]（folder 直拼后 opendir/readdir）、[[web-php-wuzhicms-template-listing-glob-dir-traversal]]（黑名单重组绕过 + glob 列目录）、[[web-php-taocms-file-manager-arbitrary-read-write-delete]]（文件管理路径可控）。本卡的特点是 `dir_list` 在参数非空时完全跳过 `getLimitDir()`。
- 变体：Windows 目标可用绝对路径/盘符；Linux 目标可用 `/` 或 `../../`，效果相同。

## 检测与防御

- **服务端**：`dir_list` 必须始终以 `getLimitDir()` 为根做 `realpath` 前缀校验，拒绝绝对路径与 `..`；不要因为参数非空就跳过限制。
- **权限**：editor 模块仅授予必需管理员，后台会话加二次认证；对目录浏览接口做频率与范围限制。
- **检测**：审计后台 `a=dir_list` 请求中 `dir_path` 含盘符、`/` 开头或 `..` 的记录；监控返回体为大量目录项 JSON 的异常响应；结合文件写入告警发现“枚举后写马”组合链。
- **响应**：发现遍历后检查同会话是否调用 `create_node`/`save_file`，清理可能写入的 WebShell 并轮换管理员凭据。
