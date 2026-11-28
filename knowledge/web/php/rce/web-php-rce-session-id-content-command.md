---
id: web-php-rce-session-id-content-command
title: PHP eval 中把 session_id() 当命令或文件名：PHPSESSID Cookie 值受控导致命令执行与文件读取
type: scenario
domain: web
path: web/php/rce
technique: php-session-id-content-command-injection
aliases:
- session_id 命令执行
- PHPSESSID 注入命令
- session_id(session_start())
- PHPSESSID=flag.php
- session id 内容受控
tags:
- php
- rce
- session
- phpsessid
- eval
- command-injection
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:17:45+08:00'
  notes: 已对照原文与图12-18核对：session_start();system(session_id()); 配合 PHPSESSID=ls/dir 执行命令（图13/15 为 Windows dir 目录回显）、show_source(session_id(session_start())) 配合 PHPSESSID=flag.php 读出 flag（图16 响应含 session id 非法字符 Warning 后仍输出 flag.php 源码，X-Powered-By PHP/5.6.27；图17/18 本地文件内容一致）。版本字符集限制描述与 PHP Warning 原文相符。dedup 除自身外均 related/new，非同链。原文未标注受影响版本，未设置 affected_versions。未验证点：目标在线靶场的命令执行路线未给出响应截图，PoC 中命令 id 为示例（原文用 ls/dir）。
---

## 一句话结论

当动态求值点（如 `eval($_GET['c'])`）允许执行 `session_start();system(session_id());` 时，PHP 会把客户端 Cookie 里的 `PHPSESSID` 值当作会话 ID 返回，随后这个值被原样送进 `system()` 执行；同类写法 `show_source(session_id(session_start()))` 则把会话 ID 当文件名读取，攻击者只需改 Cookie 即可执行命令或读取任意文件。

## 原理

- **session_id 是客户端可控数据**：PHP 的会话 ID 默认来自 Cookie `PHPSESSID`（也可由 GET/POST 传入）。`session_start()` 初始化会话后，`session_id()` 返回当前会话 ID 字符串，其内容就是客户端发来的值，服务端不会把它改写成随机值。
- **数据进入 sink**：一旦被求值的代码把 `session_id()` 的返回值交给 `system()`、反引号、`include`、`show_source()` 等 sink，会话 ID 的角色就从「会话标识」变成「命令字符串 / 文件路径」，客户端的 Cookie 直接决定执行内容或读取目标。
- **为什么常见**：CTF 题常在 eval 后禁用大量函数/字符，但 `session_start`、`session_id` 不在禁用列表；它们本身无参数即可调用，又能把外部 Cookie 数据带进代码，从而绕过对 GET/POST 参数的黑名单。
- **版本与字符边界**：PHP 对会话 ID 有字符集限制（通常为 `a-z A-Z 0-9 , -`），带空格、点号等字符时不同版本行为不同：有的会拒绝并产生 Warning，但 `session_id()` 仍返回原值，sink 仍可执行（原文在 PHP 5.6.27 本地环境用 `PHPSESSID=flag.php` 成功读出内容）。因此含空格/点的命令或文件名是否可用取决于 PHP 版本与配置，执行命令时优先使用仅由合法字符组成且无需空格的命令（如 `ls`、`id`）。

## 触发条件

- 存在 `eval`/`assert` 等动态求值点，攻击者可提交 PHP 代码。
- `session_start`、`session_id`、`system`（或目标文件函数）未被 `disable_functions` 禁用。
- 求值结果或命令输出会回显到响应（`system` 直接输出；`show_source` 高亮输出）。
- 客户端可自行设置 `PHPSESSID` Cookie。

## 利用步骤

1. 提交 `?c=session_start();system(session_id());`，让页面初始化会话并把会话 ID 当命令执行。
2. 在后续请求中把 `PHPSESSID` 改为要执行的命令（如 `id`、`ls`）；命令输出直接回显在页面。
3. 若命令需要空格或特殊字符而被会话 ID 字符集限制，改用读文件路线：提交 `?c=show_source(session_id(session_start()));`，并把 `PHPSESSID` 设为目标文件名（如 `flag.php`）。
4. 若目标文件不在当前目录或需要源码，可结合 `session_id()` 返回值构造路径（受字符集限制时先确认 PHP 版本行为）。
5. 命令执行成功后可进一步写 webshell 或反弹 shell，具体受 disable_functions 与网络策略限制。

## PoC

命令执行路线：

```http
GET /?c=session_start();system(session_id()); HTTP/1.1
Host: target
Cookie: PHPSESSID=id
```

响应中回显 `uid=...` 等命令结果。

读文件路线（原文在 PHP 5.6.27 本地靶场验证，`flag.php` 会触发会话 ID 非法字符 Warning，但 `session_id()` 仍返回该串并被 `show_source` 读取）：

```http
GET /?c=show_source(session_id(session_start())); HTTP/1.1
Host: target
Cookie: PHPSESSID=flag.php
```

## 变体与关联

- 变体：`system(session_id())` 可换成反引号、`include`、`require`、`file_get_contents` 等 sink；`session_id()` 也可通过 GET/POST 传递（取决于 `session.use_trans_sid` 等配置）。
- 关联：[[web-php-rce-eval-function-chain-flag-selection]]（同为 eval 下的函数链挑选/读取文件）；[[web-php-file-inclusion-php-filter-base64-source-read]]（另一种读源码方式）。
- 与「session 文件写入后包含」类手法不同：本卡不落盘可控内容，而是直接利用客户端会话 ID 的值本身作为 sink 输入。

## 检测与防御

- **根除**：禁止 `eval`/`assert` 执行用户输入；业务中绝不把 `session_id()` 等客户端可控值用于命令、路径、SQL 等 sink。
- **会话安全**：登录后调用 `session_regenerate_id(true)` 生成随机 ID；开启 `session.use_strict_mode`，拒绝客户端提供的未初始化会话 ID；设置 HttpOnly。
- **检测**：请求参数中出现 `session_id`、`session_start`、`show_source` 等组合，或 `PHPSESSID` 值不是高熵随机串（如为 `ls`、`flag.php`、base64 文本）时告警；审计 eval 内容。
