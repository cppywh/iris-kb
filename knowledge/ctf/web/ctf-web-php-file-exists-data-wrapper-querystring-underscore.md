---
id: ctf-web-php-file-exists-data-wrapper-querystring-underscore
title: 'PHP 条件题的 data: 包装器与 QUERY_STRING 过滤绕过：file_exists 为假但 file_get_contents 返回指定内容，参数名 %5f 编码下划线'
type: scenario
domain: ctf
path: ctf/web
technique: php-file-exists-data-wrapper-querystring
aliases:
- file_exists data://
- ^_^ 参数
- ^%5f^
- QUERY_STRING 下划线过滤
- data:,(●'◡'●)
- PHP 文件函数条件绕过
tags:
- ctf
- web
- php
- data-uri
- wrapper
- file-exists
- query-string
- filter-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:39:15+08:00'
  notes: 已对照原文关卡8核对全部条件（^_^ 赋值、值禁 . % 数字与 http/https/ftp/telnet、QUERY_STRING 禁 _、smile!=0、file_exists 为假且 file_get_contents 等于 (●'◡'●)）与原文 payload ?^%5f^=data:,(●'◡'●) 一致；本机 PHP 7.3.4 复核 file_exists('data:,hello')=false、file_get_contents 返回逗号后内容、parse_str('^%5f^=x') 键为 ^_^，共三条关键行为成立。dedup 与 ctf-web-php-weak-compare-php-filter-data-wrapper（php://filter 满足弱比较）非同一链。未复现原文靶场。
---

## 一句话结论

当源码要求参数名 `^_^` 但 `$_SERVER['QUERY_STRING']` 不能含 `_`、参数值不能含 `.`/`%`/数字与 `http|https|ftp|telnet` 字样、同时要求 `file_exists(值)` 为假而 `file_get_contents(值)` 返回指定字符串时，用 `^%5f^` 让原始 QUERY_STRING 不含下划线而 `$_GET['^_^']` 正常取值，值取 `data:,(●'◡'●)`：`data:` 包装器没有文件系统实体，`file_exists` 返回 false，`file_get_contents` 却直接返回逗号后的内容。

## 原理

- **QUERY_STRING 与 $_GET 的解析差异**：`$_SERVER['QUERY_STRING']` 是未解码的原始串，可以直接做「不得包含 `_`」之类的字符检查；而 PHP 在构造 `$_GET` 时会按 `&` 拆分、URL 解码参数名。把参数名写成 `^%5f^`，原始串里没有 `_` 字符，解码后 `$_GET` 的键却是 `^_^`，于是「过滤看到的」与「代码使用的」不是同一个字符串。
- **file_exists 与 file_get_contents 对 data: 的行为差异**：`file_exists()` 走文件系统 stat 检查，`data:` 是内存伪协议、没有对应文件，返回 false；`file_get_contents()` 支持 `data:` 包装器，按 RFC 2397 解析 `data:[<mediatype>][;base64],<data>`，直接返回逗号后的数据。
- 因此「文件不存在」与「能读到指定内容」这两个看似矛盾的条件可以同时成立：`file_exists('data:,(●'◡'●)') === false`，`file_get_contents('data:,(●'◡'●)') === "(●'◡'●)"`。
- 值黑名单只禁 `.`、`%`、数字和 `http/https/ftp/telnet` 等，`data:` 形式不包含这些片段；约定内容 `(●'◡'●)` 也不含被禁字符。
- 上述 `file_exists`/`file_get_contents` 行为与 `%5f` 参数名解码在本机 PHP 7.3.4 复核一致；原文另有若干值判断（如非零/内容比较），其具体比较写法取决于题目源码与 PHP 版本，本卡不展开未核实的细节。

## 触发条件

- PHP 源码把用户可控值直接传给 `file_exists` 与 `file_get_contents`，且允许 URL 包装器（`allow_url_fopen` 开启，data 包装器默认可用）。
- 参数名含被过滤字符（如下划线），过滤基于 `QUERY_STRING` 原始串而非 `$_GET` 键。
- 值黑名单未覆盖 `data:` 协议，或只按关键字过滤。

## 利用步骤

1. 读源码/题目提示，确认参数名、QUERY_STRING 字符限制、值黑名单与 `file_exists`/`file_get_contents` 的条件组合。
2. 把参数名 `^_^` 中的 `_` 编码为 `%5f`：`^%5f^`；确认原始串不含 `_`，PHP 解析出的键仍为 `^_^`。
3. 值使用 `data:,(●'◡'●)`（或按题目要求的内容）：`file_exists` 为假、`file_get_contents` 返回指定串。
4. 发送请求，满足全部条件后回显 key；若浏览器/工具自动解码 unicode，注意目标串保持原样。

## PoC

```http
GET /base13/index.php?^%5f^=data:,(●'◡'●) HTTP/1.1
Host: lab.example.com
```

要点：

```text
QUERY_STRING: ^%5f^=data:,(●'◡'●)   # 原始串不含 "_"
$_GET['^_^']        = "data:,(●'◡'●)" # 参数名解码后为 ^_^
file_exists(...)    = false           # data: 无文件实体
file_get_contents() = "(●'◡'●)"       # 返回逗号后的数据
```

原文实测该请求得到 key（key 值不在本卡重复）。

## 变体与关联

- `%5f` 与 `%5F` 等价；任意被禁字符都可尝试用百分号编码绕过基于原始串的检查（如 `%2e` 绕过 `.` 过滤）。
- 其它包装器：`php://filter` 读源码、`php://input` 读请求体、`expect://`（需扩展）执行命令；若 `allow_url_fopen` 关闭则 http/https/ftp 失效，但 data/php 等本地包装器仍可能可用。
- 关联：[[ctf-web-php-weak-compare-php-filter-data-wrapper]]（data:// 满足内容校验的另一种组合）、[[web-php-query-string-get-parser-differential-upload]] 与 [[web-php-param-name-leading-space-parser-differential]]（QUERY_STRING 原始串与 $_GET 解析差异的其它利用）。

## 检测与防御

- 防御：不要对用户输入直接调用文件函数；确需读取时使用固定路径 + 白名单，禁用 `data:`、`http:` 等包装器（`allow_url_fopen=Off` 只能挡住远程，需用流包装器白名单）。
- 防御：参数名校验与业务取值使用同一份解析结果；对解码后的键做正则白名单，不要只查原始 QUERY_STRING。
- 防御：条件判断避免「文件存在性 + 内容读取」双重语义，改用服务端固定映射。
- 检测：请求参数名中出现 `%5f`/`%2e` 等编码、值为 `data:`/`php://` 等 scheme；关注 file_exists 与 file_get_contents 结果不一致的异常访问。
