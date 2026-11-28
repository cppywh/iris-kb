---
id: web-php-file-inclusion-xhcms-single-entry-r-param-traversal
title: xhcms 单入口 include('files/'.$r.'.php') 路径穿越：addslashes 不拦点斜杠，可包含任意目录 PHP 文件
type: scenario
domain: web
path: web/php/file-inclusion
technique: xhcms-single-entry-include-r-path-traversal
aliases:
- xhcms 文件包含
- ?r=../ 路径穿越包含
- addslashes 不影响文件包含
- 单入口 include 拼接 r
- files/ 目录穿越
tags:
- php
- file-inclusion
- path-traversal
- addslashes
- source-audit
- cms
- lfi
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V812
  verified_at: '2026-11-15T11:15:10+08:00'
  notes: 已对照原文全文核对（原文无图片，img 目录为空）：index.php『$file=addslashes($_GET['r']); $action=$file==''?'index':$file; include('files/'.$action.'.php')』与 admin/index.php 同样写法、addslashes 不拦 ../、?r=2 与 ?r=../1 分别包含 files/2.php 与根目录 1.php 的演示，卡内原理/触发条件/PoC 与原文一致。卡片如实标注边界：原文用自建 php 文件证明 include 穿越与执行，未给出上传/日志写文件的完整 RCE 链路，confidence=medium 合理。dedup：仅自匹配，其余 beescms/PopojiCMS/LatePoint/ThinkPHP 等均为不同 CMS 与参数，related/new；dup-scan 无本卡 pair。原文无受影响版本，未设 affected_versions。未执行文中命令。
---

## 一句话结论

xhcms 的 `index.php`（及 `admin/index.php`）把 `$_GET['r']` 经 `addslashes` 后直接拼进 `include('files/' . $action . '.php')`；addslashes 只转义引号/反斜杠/NUL，不处理 `.` 与 `/`，因此 `?r=../1` 可穿越到上级目录包含任意路径下以 `.php` 结尾的文件，形成本地文件包含原语。

## 原理

- 源码：`$file = addslashes($_GET['r']); $action = $file == '' ? 'index' : $file; include('files/' . $action . '.php');`
- `addslashes` 的语义是给 `'`、`"`、`\`、NUL 加反斜杠，用于防 SQL 注入/字符串逃逸；它完全不影响目录分隔符与 `..`，对 `include` 的路径解析没有任何防护作用。
- PHP 的 `include` 接受相对路径并解析 `..`：`files/../1.php` 即根目录 `1.php`；`files/../../../../tmp/x.php` 可指向系统临时目录或上传目录中的 PHP 文件。
- 包含的文件若为 PHP 代码会被执行；若为其他内容则按文本输出（可读文件）。因此该原语在存在“可写入的 .php 文件”（上传、日志、session、临时文件）时可升级为 RCE。
- 同一 CMS 的 `admin/index.php` 存在相同写法；文章另在 `files/` 与根目录自建 `2.php`/`1.php` 演示 `?r=2` 与 `?r=../1` 均可包含执行，证明路径穿越成立。

## 触发条件

- 目标为 xhcms（单入口 `?r=` 路由）。
- PHP 未开启 `open_basedir` 限制或限制范围可穿越；include 路径可用 `..`。
- 要执行任意代码，需要目标上存在攻击者可影响内容的 `.php` 文件（如上传目录、日志、临时文件）；否则只能包含既有 PHP 文件。

## 利用步骤

1. 访问 `?r=../../../../etc/passwd%00` 之类（PHP 5.3 以下 NUL 截断）不适用（后缀强制 `.php`）；先确认路径穿越：`?r=../install/index` 等能否加载上级目录文件。
2. 在可写目录（上传/日志/临时目录）放置或生成 `.php` 文件；结合上传/日志包含等二次手法。
3. 请求 `?r=../upload/xxx`（实际路径为 `files/../upload/xxx.php`）包含并执行。
4. 同理探测 `admin/?r=../..` 等后台入口。

PoC（原文演示，自建文件）：

```php
// 根目录 1.php：<?php phpinfo();
GET /?r=../1 HTTP/1.1
Host: target
// 实际 include('files/../1.php')
```

## 变体与关联

- 同类“addslashes 只防 SQL 不防 include 路径穿越”的审计模式可推广到任意单入口 include 拼接。
- 关联：`web-php-file-inclusion-filter-chain-exec-write-webshell`（include 点用 php://filter 写马）、`web-php-file-inclusion-thinkphp6-loadlangpack-detect-var-traversal-include`（其他框架的 include 穿越）；xhcms 的 SQL 注入另见 `web-generic-sqli-xhcms-multi-point-updatexml-error-injection`。
- 边界：未验证从外部直接获取可写 .php 文件的完整链路；原文仅用自建文件证明 LFI/路径穿越，因此 confidence=medium，RCE 需依赖上传/日志等二次原语。

## 检测与防御

- 不要用 `addslashes` 处理路径/文件名；对 `r` 使用白名单映射（只允许已知页面名），禁止 `..`、`/`、`\` 与绝对路径。
- 开启 `open_basedir` 限制包含范围；上传目录禁止 PHP 解析。
- 审计所有 `include/require` 拼接点；监控含 `../` 的 `r` 参数请求。
