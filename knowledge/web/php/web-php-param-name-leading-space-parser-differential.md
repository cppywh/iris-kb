---
id: web-php-param-name-leading-space-parser-differential
title: PHP 参数名前导空白解析差异绕过 WAF：?%20num= 被 PHP 还原为 num 而 WAF 按原始串放行
type: scenario
domain: web
path: web/php
technique: php-param-name-leading-space-parser-differential
aliases:
- 参数名前加空格绕过 WAF
- '%20num 绕过'
- PHP 参数名解析差异
- query string 参数名前导空格
- Easy Calc WAF 绕过
- PHP 变量名规范化
tags:
- web
- php
- waf-bypass
- parser-differential
- query-string
- parameter-pollution
- eval
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V756
  verified_at: '2026-11-14T13:45:07+08:00'
  notes: 已对照原文与全部42张图核对：图33 calc.php 前端、图34 URL 为 calc.php?%20num=1;var_dump(scandir(chr(47))) 回显根目录（含 f1agg），图35 以 chr(47).chr(102).chr(49).chr(97).chr(103).chr(103) 读 f1agg 得 flag{cd181f15-8fca-45b2-9a03-1d881341575b}，与卡片 PoC 一致（已把原文/卡片中的「fla gg」笔误修正为 f1agg）；本地 PHP 7.3.4 parse_str 实测：前导空格及 %20 均被剥离为 num、参数名中间空格/点转下划线，支持卡片原理。dedup 唯一 duplicate 为卡片自身（已入库），dup-scan 无涉及 pair。未验证点：未复现目标 Easy Calc WAF，WAF 按原始串精确匹配 num 的规则细节按原文描述。
---

## 一句话结论

当 WAF 按原始 query string 精确匹配参数名（如拦截 `num=` / `num` 参数）而应用从 `$_GET['num']` 取值时，可把参数名写成带前导空格的形式（`?%20num=...`）：WAF 看到的是 ` num`，不命中其规则；PHP 解析查询字符串时会去掉参数名前导空白，`$_GET['num']` 仍能取到值，从而把被 WAF 拦截的参数与 payload 送进后端（如 Easy Calc 中直达 `eval('echo '.$num.';')`）。

## 原理

- **PHP 的参数名规范化**：PHP 把查询字符串解析进 `$_GET` 时对参数名做规范化——前导空白被去掉，参数名中间的空格和点被转换为下划线。本地 PHP 7.3.4 实测：`parse_str(' num=1')` 得到 `['num' => '1']`；`parse_str('a b=1&a.b=2')` 两个键都变成 `a_b`（后者覆盖前者）。
- **WAF 看到的是原始字节**：多数 WAF 在 PHP 之前按原始请求行/query 做正则（例如匹配 `(?:\?|&)num=`、或参数名恰为 `num`）。`?%20num=`（或 `?%20num=` 原文中的 `? num=`）的参数名是「空格+num」，不满足「参数名等于 num」或「`?num=`/`&num=`」的精确规则，因而放行；若规则只做无边界子串匹配 `num` 仍可能命中，需按目标 WAF 实际规则选择分隔符（前导空格、制表符 `%09`、多点等）。
- **根因是解析差异**：校验端与执行端对「参数名」的理解不同——WAF 把 `%20num` 当作另一个参数名，PHP 归一化后当作 `num`；同一请求在两套解析器里映射到不同逻辑参数。
- **配合代码执行**：Easy Calc 中 `eval('echo '.$str.';')` 的黑名单过滤了空格、引号、反斜杠、`$`、`/` 等字符，拿到参数通路后再用 `chr(47)`（`/`）等编码拼接构造 `scandir(file_get_contents(...))`，即可 `scandir("/")`、读 flag；黑名单格式的绕过属于同一利用链的第二段。
- **为什么不是普通编码绕过**：这里不是把 payload 字符编码后让 PHP 解码（PHP 对参数值只做 URL 解码），而是利用参数名归一化规则让 WAF 与 PHP 对参数边界产生分歧，属于参数解析层面的差异。

## 触发条件

- WAF/前置过滤器按原始 query string 对参数名做精确/半精确匹配，且未把 `%20`、`%09` 等空白编码纳入参数名规则。
- 后端为 PHP（`$_GET`/`$_REQUEST` 取值），PHP 版本存在「前导空白剥离、中间空格/点转下划线」的参数名规范化行为（常见 5.x/7.x 版本成立，其他版本需实测）。
- 目标参数参与危险操作（如 eval、文件读取），WAF 原本用于拦截该参数的 payload。
- 攻击者可直接构造任意 query string（无需浏览器）。

## 利用步骤

1. 确认目标参数被 WAF 拦截：直接请求 `?num=1` 若被 400/403/自定义拦截页阻断，记录规则特征。
2. 在参数名前加空格编码后重试：`?%20num=1`（或 `?%09num=1`、`?%20num=1` 变体），观察是否恢复正常业务响应。
3. 若通过，直接在「空格+参数名」上承载原 payload；PHP 归一化后会把它交给原参数处理逻辑。
4. 结合业务黑名单选择第二段绕过（如 `chr()` 拼接绕过 `/`、引号、空格过滤），完成目录列举/文件读取/RCE。
5. 记录 WAF 放行时所匹配的规则边界（精确匹配还是子串匹配），据此选择 `%20`/`%09`/多个前导空白等变体。

## PoC

```text
# 直接请求被 WAF 拦截
GET /calc.php?num=1 HTTP/1.1

# 参数名前加空格编码，WAF 视为另一个参数名而放行；PHP 还原为 $_GET['num']
GET /calc.php?%20num=1;var_dump(scandir(chr(47))) HTTP/1.1
→ 回显根目录列表（发现 f1agg 等文件）

GET /calc.php?%20num=1;var_dump(file_get_contents(chr(47).chr(102).chr(49).chr(97).chr(103).chr(103))) HTTP/1.1
→ 回显 flag 内容
```

原文环境（RoarCTF 2019 Easy Calc）实测通过 `calc.php?%20num=...` 绕过 WAF 并读取 flag；同一请求若写成 `?num=...` 会被拦截。PHP 侧行为可用 `php -r "parse_str(' num=1', \$a); var_dump(\$a);"` 复现（输出键为 `num`）。

## 变体与关联

- **空白/分隔符变体**：`%20`、`%09`、`%0a`、多个前导空格、全角空格（取决于 PHP 与 WAF 的编码处理）；中间空格/点转下划线的特性也可用于构造与校验端不同的参数名。
- **同源解析差异**：`$_SERVER['QUERY_STRING']` 校验与 `$_GET` 使用不一致时，可用重复参数/尾随字符让两边取值不同，见 `[[web-php-query-string-get-parser-differential-upload]]`；不可见 Unicode 参数名见 `[[web-php-unicode-bidi-hidden-get-parameter]]`。
- **第二段黑名单绕过**：`chr()` 拼接变量/函数绕过字符黑名单，见 `[[web-php-rce-chr-concat-variable-function-blacklist-bypass]]`。
- **HTTP 走私/请求体变体**：WAF 若只检查 GET 参数，可把同名参数放到 POST body（PHP 的 `$_REQUEST` 仍能取到），或用重复 Content-Length 走私请求体，见 `[[web-generic-http-smuggling-chunked-waf-body-inspection-bypass]]`。

## 检测与防御

- 检测：审计日志中出现 `%20`/`%09`/`%0a` 等空白编码紧跟参数名的请求；同一参数名在原始串与 PHP 归一化后不一致的访问；WAF 放行但后端执行了危险函数的调用链。
- 防御：WAF 在规则匹配前按目标应用相同的解析语义（PHP 参数名规范化）归一化 query，或直接解析参数名做白名单；拒绝参数名含空白/控制字符/编码空白的请求。
- 防御：应用层对参数名做显式白名单（`isset($_GET['num'])` 之外再校验键名格式）；避免把用户输入放入 `eval`，使用安全的表达式求值器。
- 防御：部署 RASP 监控 `eval`/`scandir`/`file_get_contents` 等危险调用，作为 WAF 被绕过的后置防线。
