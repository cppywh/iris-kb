---
id: web-php-file-inclusion-xhcms-index-r-param-path-truncation
title: 熊海CMS 单入口 r 参数 include 的路径长度截断利用：追加超长点号丢弃 .php 后缀，包含任意非 PHP 本地文件（PHP 5.2.17）
type: scenario
domain: web
path: web/php/file-inclusion
technique: include-suffix-path-length-truncation-non-php
aliases:
- 熊海CMS 文件包含
- xhcms LFI
- r 参数包含
- 路径长度截断包含
- files r php
tags:
- php
- lfi
- file-inclusion
- path-truncation
- cms
- source-audit
- xhcms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V816
  verified_at: '2026-11-15T12:20:29+08:00'
  notes: 已对照原文核对：index.php/admin/index.php 同款 include、addslashes 不影响 ../、PHP 5.2.17 下超长点号截断包含非PHP文件；已修正 admin 入口目录层数为 ../../ 并澄清 checklogin 只作用于被包含功能文件。dedup_review 成立（既有卡覆盖 ../ 直含 .php，本卡补非 PHP 截断与 admin 副本）。
---

## 一句话结论

熊海CMS（xhcms）的单一入口 `index.php` 与 `admin/index.php` 都执行 `$file=addslashes($_GET['r']); $action=$file==''?'index':$file; include('files/'.$action.'.php');`，`addslashes` 不影响 `../`，可用 `r=../1` 包含站点根目录任意 php 文件；对非 php 文件则用超过系统上限的点号触发路径长度截断、丢弃 `.php` 后缀（原文仅在 PHP 5.2.17 测试成功）。

## 原理

- 源码形态：`error_reporting(0); $file=addslashes($_GET['r']); $action=$file==''?'index':$file; include('files/'.$action.'.php');`。`r` 为空时加载 `files/index.php`，否则加载 `files/<r>.php`。
- 穿越：`include('files/'.$action.'.php')` 中 `files/` 是相对路径前缀；`r=../1` 拼成 `files/../1.php`，文件系统归一化后等价于根目录 `1.php`。多层 `../` 可继续向上，读取站点之外的 php 文件（受 `open_basedir`/权限限制）。
- 后缀限制与截断：路径末尾固定拼 `.php`，若目标不是 php 文件（txt、日志、上传图片），可在 `r` 末尾追加大量 `.`（原文 Windows 环境下超过 256 字节，Linux 超过 4096 字节）触发 PHP 旧版本的路径长度截断，`.php` 被截掉后实际包含目标文件。原文注明该截断只在 PHP 5.2.17 成功，其它版本不可用。
- `addslashes` 的局限：只转义单引号、双引号、反斜杠与 NUL；`../`、点号、字母数字都不受影响，因此无法阻止目录穿越。
- 后台入口 `admin/index.php` 是同一段代码且自身不 require 鉴权文件，无需登录即可访问；它 `include` 的后台功能文件才 `require '../inc/checklogin.php'`，该文件只判断 `$_COOKIE['user']` 非空（按原文所列源码），`Cookie: user=<任意非空>` 可绕过。
- 危害：完整 LFI 原语——包含本地 `.php` 会直接执行；包含上传的图片/日志等需要截断，若任何上传点允许内容可控，即可升级为 RCE。

## 触发条件

- 目标部署熊海CMS，`index.php` 或 `admin/index.php` 可访问。
- 目标文件路径可被 `files/` 前缀 + `../` 归一化命中；目标为 `.php` 文件时无需截断。
- 非 php 目标的截断依赖 PHP 版本缺陷（原文实测仅 5.2.17）；新版本 PHP 失效。
- `open_basedir` 未限制到无法到达的目录。

## 利用步骤

1. 在站点根目录放置测试文件 `1.php`（内容 `<?php phpinfo();?>`），访问 `/index.php?r=../1`，返回 phpinfo 说明穿越包含成立。
2. 包含系统/站点其它 php 文件时调整 `../` 层数：`r=../../path/to/file`。
3. 对非 php 文件：`/index.php?r=../test.txt` + 超过 256 个点号（Windows），让 `.php` 后缀被截断；原文用 txt 内写 `phpinfo` 演示。
4. 后台入口同理：目标文件在根目录时用 `/admin/index.php?r=../../1`（`admin/` 下 `../` 只到 `admin/`，需多退一层；后台入口本身无需登录，被包含的功能文件才校验 `Cookie: user` 非空）。

## PoC

```http
GET /index.php?r=../1 HTTP/1.1
Host: target
```

```http
GET /index.php?r=../test.txt................................................................................(总长>256个点) HTTP/1.1
Host: target
```

```http
GET /admin/?r=../../1 HTTP/1.1
Host: target
Cookie: user=1
```

```text
# 响应：phpinfo() 输出，说明包含并执行成功
```

## 变体与关联

- 变体：`r` 可尝试伪协议（`php://filter`、`data://`，取决于 `allow_url_include`）替代截断；也可包含日志/会话/上传文件减少本地文件依赖。
- 变体：同 CMS 的后台 `admin/index.php` 是复制粘贴的同一入口，两个 LFI 点应同时排查。
- 关联：[[web-php-file-inclusion-xhcms-single-entry-r-param-traversal]] 已覆盖同一 `include('files/'.$r.'.php')` sink 的 `../` 直接包含 `.php`；本卡不重复该部分，补充的是**非 PHP 目标**的路径长度截断（原文 PHP 5.2.17 实测）与 admin 副本，两卡按 sink 关联。
- 关联：[[web-php-file-inclusion-bluecms-pay-param-path-truncation-avatar-rce]] 是同一时代 CMS 中 `include` 拼接参数 + 路径截断的同类形态；上传+包含组合见 `web/php/file-inclusion` 目录。
- 边界：PHP 新版无路径截断；`open_basedir` 限制；`include_path` 相对路径解析差异；目标文件不存在时 `include` 报 warning 但 `error_reporting(0)` 可能无回显，需用可执行文件确认。

## 检测与防御

- 检测：`r` 参数包含 `../`、`..\\`、绝对路径、大量点号/超长串、`php://`；请求返回的页面内容与预期模板不符。
- 修复：用白名单数组映射 `r` 到固定模板文件（`if(!in_array($r, [...], true)) $r='index';`），禁止把请求参数拼进 `include` 路径；升级 PHP。
- 加固：`open_basedir` 限制包含范围；关闭不必要的 `allow_url_include`；`error_reporting` 关闭不应成为安全假设。
