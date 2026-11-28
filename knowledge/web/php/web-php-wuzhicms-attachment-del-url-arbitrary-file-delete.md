---
id: web-php-wuzhicms-attachment-del-url-arbitrary-file-delete
title: wuzhicms 附件管理 del 的 url 参数未经路径归一化：不在附件表即 my_unlink(ATTACHMENT_ROOT.$path) 删除服务器任意文件
type: scenario
domain: web
path: web/php
technique: wuzhicms-attachment-del-url-unlink-traversal
aliases:
- wuzhicms 任意文件删除
- attachment del url 删除
- my_unlink 路径穿越
- remove_xss 不防穿越
- 删除 install.lock
- unlink 任意文件
tags:
- php
- wuzhicms
- arbitrary-file-delete
- path-traversal
- unlink
- admin
- cms
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V786
  verified_at: '2026-11-14T22:42:22+08:00'
  notes: 已对照原文61图与v4.1.0源码核对del()/my_unlink/remove_xss；漏洞成立（path未归一化+WWW_ROOT级穿越）；修正：原文url=./test.txt按ATTACHMENT_ROOT=WWW_ROOT.'uploadfile/'只会指向uploadfile内，「操作成功」为无条件提示，删除Web根文件需url=../test.txt；未实网复现
---

## 一句话结论

wuzhicms 附件管理控制器 `coreframe/app/attachment/admin/index.php` 的 `del()` 在不传 `id` 而传 `url` 时，先 `remove_xss()`（只处理不可打印字符与 XSS 关键字，不过滤 `../`）、再 `str_ireplace(ATTACHMENT_URL,'',...)`，若该 path 在 `attachment` 表中不存在，就直接 `my_unlink(ATTACHMENT_ROOT.$path)`（v4.1.0 中 `ATTACHMENT_ROOT = WWW_ROOT.'uploadfile/'`）；`$path` 未做路径归一化，可用 `../` 跳出附件目录删除任意文件。原文用 `url=./test.txt` 并看到「操作成功」回显，但按该常量该路径只指向 `uploadfile/./test.txt`，删除 Web 根文件需 `url=../test.txt`。

## 原理

- **分支逻辑**：`del()` 中 `if ($id) {...}` 走数据库记录删除（path 从表中取）；`else` 分支要求 `url` 非空，`$path = str_ireplace(ATTACHMENT_URL, '', $url)` 后 `get_one('attachment', ['path'=>$path])`。查询为空（该相对路径没有对应附件记录）时直接进入 `my_unlink(ATTACHMENT_ROOT.$path)`——攻击者传入任意不存在的相对路径，都命中「查不到 → 直接删」分支。v4.1.0 源码中 `ATTACHMENT_ROOT = WWW_ROOT.'uploadfile/'`（`www/configs/web_config.php`），因此相对路径以 uploadfile 目录为基准。
- **过滤无效**：`remove_xss()` 是 Kses 风格过滤器，只移除不可打印控制字符、HTML 标签/属性与 `javascript:`、`&#x` 实体编码等 XSS 载荷，不处理 `.` 与 `/`；`str_ireplace(ATTACHMENT_URL,'',$url)` 只剥离附件 URL 前缀，`./`、`../` 原样保留。
- **sink**：`my_unlink($path)` 仅 `file_exists($path)` 后 `unlink($path)`，没有 `realpath` 前缀校验或 `basename` 限制。
- **危害**：删除任意可写文件（安装锁、配置、模板、上传文件、备份、.htaccess 等）；可导致重装/重置（删除 `install.lock` 后走安装流程）、站点破坏、掩盖痕迹，配合上传/写入类漏洞可形成「先传后删」等组合。
- **路由**：示例 `GET /index.php?v=del&url=../test.txt&m=attachment&f=index&_su=wuzhicms&_menuid=29&_submenuid=52`（原文请求为 `url=./test.txt`），`_su=wuzhicms` 表示加载 `attachment/admin` 控制器。

## 触发条件

- 拥有 wuzhicms 后台附件管理会话（`_su=wuzhicms` 后台路由）。
- Web 进程对目标文件可写/可删（站点目录通常同用户）。
- 目标 path 未命中 `attachment` 表记录（攻击者构造不存在的相对路径即可）。

## 利用步骤

1. 在 Web 根目录放置一个测试文件（原文为 Web 根下 `test.txt`，0 KB）。
2. 抓包获得删除请求模板，改 `url` 参数为穿越路径：`url=../test.txt`（从 `uploadfile/` 上跳到 Web 根）或 `url=../../任意文件`（按 `ATTACHMENT_ROOT` 相对层级上跳）。
3. 发送请求，页面提示「操作成功」；确认测试文件消失（注意该提示在 `file_exists` 为假、未执行 unlink 时也会输出，必须实际核对文件）。
4. 按同样方式删 `install.lock`、`configs/*.php`、模板缓存等敏感文件；删除前用同站目录列举（见关联卡）确认路径。

## PoC

```text
GET /index.php?v=del&url=../test.txt&m=attachment&f=index&_su=wuzhicms&_menuid=29&_submenuid=52 HTTP/1.1
Host: target
Cookie: <管理员会话>
```

（原文另给出附件目录内相对路径的常规包：`url=qr_image/mobile.png`，证明正常删除能力。原文删除 Web 根文件用的是 `./test.txt`，但按 `ATTACHMENT_ROOT=WWW_ROOT.'uploadfile/'` 该值落在 `uploadfile` 内，删除 Web 根文件应为 `../test.txt`；原文的「操作成功」并不能证明删除成功。）

## 变体与关联

- 变体：`url` 传 `../` 多层上跳，删除 `ATTACHMENT_ROOT` 之外的配置、日志、备份；删除 `install.lock` 后若安装目录仍在，可尝试重装劫持。
- 关联：[[web-php-cmseasy-image-deleteimg-dir-traversal-file-delete]]、[[web-php-ibos-database-restore-key-unlink-traversal]]、[[web-php-zentao-backup-editor-arbitrary-file-delete]]（同属 PHP CMS 后台 unlink 穿越，过滤对象各异）；目录列举情报可配合 [[web-php-wuzhicms-template-listing-glob-dir-traversal]]。
- 边界：需后台会话；文件级权限受限时只能删除 Web 进程可写的文件。

## 检测与防御

- 删除前 `realpath()` 归一化并校验必须位于附件根目录内；只允许删除附件表中有记录且属当前用户上传的文件。
- 过滤按路径段处理：拆分 `/`、`\` 后拒绝 `.`、`..`；不仅依赖字符串替换。
- 后台操作加 Token 与审计日志；升级/替换停止维护的 wuzhicms。
