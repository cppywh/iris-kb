---
id: web-php-zbzcms-up-php-run-del-arbitrary-file-delete
title: ZBZCMS include/up.php 未授权任意文件删除：run=del 直收 POST url 交 unlink，无路径与鉴权限制
type: scenario
domain: web
path: web/php
technique: zbzcms-up-php-unauth-unlink-arbitrary-file
aliases:
- ZBZCMS 任意文件删除
- up.php run=del
- unlink url 参数
- 某CMS 任意文件删除
tags:
- php
- cms
- zbzcms
- file-delete
- unlink
- unauth
- path-traversal
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V840
  verified_at: '2026-11-16T02:11:12+08:00'
  notes: 已对照原文与26张图核对：run=del 的 $_POST[url] 直交 unlink 源码（图11）一致，图12 为 POST /cms/cms/include/up.php?run=del 提交 url=123.txt。核对时修正：实际 URL 为 /cms/cms/include/up.php（原卡漏一层 cms）；PoC 方法改为 POST；变体中错误的链接 id 已改为实际上传卡 web-generic-file-upload-zbzcms-three-unauth-upload-php-webshell。未验证点：原文未展示响应体，1/0 返回语义据源码；未本地复现；frontmatter 无 sources/source_url。
---

## 一句话结论

ZBZCMS 的 `cms/cms/include/up.php` 在 `run=del` 分支直接执行 `$url=$_POST['url']; if(!unlink($url)){echo 0;} else echo 1;`，没有登录校验、路径归一化或白名单；未授权访问并传入任意文件路径即可删除服务器上 Web 进程可删的任意文件（含 `install.lock`、配置、`.htaccess` 等，导致重装/绕过/破坏）。

## 原理

- **代码形态**：`include/up.php` 按 `$_GET['run']` 分派，`del` 分支把 POST `url` 原样交给 `unlink()`，成功返回 `1`、失败返回 `0`。没有任何 `realpath`、`basename`、前缀校验或权限判断。
- **为什么任意**：`unlink()` 接受相对/绝对路径，相对路径以当前工作目录（`include/` 目录）为基准，`../` 可跳出到站点任意目录；Web 进程对站点文件通常有写/删权限。
- **危害**：可删除 `install.lock` 触发重新安装、删除 `.htaccess`/`httpd.ini` 解除伪静态或访问限制、删除缓存/配置造成破坏；与同 CMS 的任意文件写入/上传组合可清痕或制造安装流程接管机会。
- **无鉴权**：`up.php` 同时承载上传（`run=file`）等功能，未引入登录校验，外部可直接调用删除分支。

## 触发条件

- 目标为 ZBZCMS，`/cms/cms/include/up.php` 可未授权访问；
- Web 进程对目标文件有删除权限；
- 已知或可推测目标路径（相对 `include/` 目录或绝对路径）。

## 利用步骤

1. 未授权 POST 到 `up.php?run=del`，`url` 填目标文件路径（如 `123.txt`、`../config.php`、绝对路径）。
2. 观察响应：`1` 表示删除成功，`0` 表示失败/不存在。
3. 对 `install.lock`、`.htaccess`、配置文件等执行删除，配合其它漏洞继续利用。

## PoC

```http
POST /cms/cms/include/up.php?run=del HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

url=123.txt
```

响应 `1` 即删除成功；`url` 可按相对/绝对路径调整（如 `../cms/include/up.php`、`C:/path/file`）。

## 变体与关联

- **同文件任意文件上传**：`up.php?run=file` 的 path/filename 可控，可直接上传 PHP（见 [[web-generic-file-upload-zbzcms-three-unauth-upload-php-webshell]]）；删除与上传同属该未鉴权文件管理脚本。
- **同类 CMS 删除**：见 [[web-php-yxcms-admin-files-del-photo-delpic-arbitrary-file-delete]]、[[web-php-bluecms-user-face-pic3-lit-pic-arbitrary-file-delete]]，均遵循「后台/未授权参数直拼 unlink」模式。

## 检测与防御

- `up.php` 等文件操作脚本统一加登录与权限校验；
- 删除前 `realpath()` 归一化并限制在允许目录，拒绝 `../`、绝对路径与空字节；不要用用户输入直接做 `unlink`；
- 关键文件（install.lock、配置、.htaccess）设为不可删并做完整性监控；Web 进程最小权限；
- 日志记录删除原始参数与结果，WAF 检测 `run=del` 与 `url=` 路径穿越。
