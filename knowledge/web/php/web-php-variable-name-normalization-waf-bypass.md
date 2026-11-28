---
id: web-php-variable-name-normalization-waf-bypass
title: PHP 变量注册规范化绕过 WAF：键值 URL 解码、变量名 %00 截断与空格/点/[ 转下划线
type: scenario
domain: web
path: web/php
technique: php-variable-name-normalization-waf-bypass
aliases:
- PHP 变量名截断
- '%00 参数名截断'
- PHP 参数名点转下划线
- 未闭合 [ 转下划线
- 键值 URL 解码绕过
- php_variables.c 解析差异
tags:
- web
- php
- waf-bypass
- parser-differential
- url-decode
- null-byte
- parameter-name
- query-string
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V814
  verified_at: '2026-11-15T12:35:51+08:00'
  notes: 正文与php_variables.c片段核对，并在本机PHP 7.3.4实测：admin%00x→admin（值x%00y长度3不截断）、a.b→a_b、c[→c_、%20d→d、e+f→e_f（parse_str）；另用php -S实测GET/Cookie：Cookie a%20b=c%3Dd→a_b、e%00f=g%00h→e（名称URL解码/%00截断对Cookie同样成立）。已修正卡片错误：原文/卡片中“二次编码 %253C 经PHP一次解码还原为<”不成立（PHP变量注册只解一次，实测q=%253Cscript%253E→%3Cscript%3E），已在原理/利用步骤2/PoC三处改为“仅当应用层再解码一次时二次编码才可利用”，staging与knowledge同步。未验证点：ingest/tmp/10958/img为空，正文7张截图均为外链图床未落盘，无法逐图核对（卡片仅依据正文文字与代码片段）；未对具体WAF产品实战。dedup top候选leading-space卡仅覆盖前导空格+Easy Calc实战，本卡为其超集且含%00/点/括号/解码等不同变换，判新增成立；dup-scan.json早于建卡不涉及。
---

## 一句话结论

PHP（以 7.3.4 FPM 验证，`main/php_variables.c` 同源逻辑长期存在）在把请求解析进 `$_GET/$_POST/$_COOKIE` 时，会先按 `&`、`=` 切分，再对变量名和值分别做一次 URL 解码；注册变量名时忽略前导空格、把名称中间的空格和点转成 `_`、把未闭合的 `[` 也转成 `_`，并且变量名在 URL 解码后按 C 字符串处理（`%00` 之后被截断），而值按解码后的长度注册不被 NUL 截断。WAF 若按原始字节或仅一次解码后的参数名/值做匹配，就会与 PHP 实际注册的键值不一致，可借此绕过基于参数名或编码值的规则。

## 原理

- **键和值各做一次 URL 解码**：`php_default_treat_data`/`php_register_variable_ex` 的流程是先取请求串、按 `&` 分割、按 `=` 分 key/value，然后分别 `php_url_decode(var)` 与 `php_url_decode(val)`。因此 PHP 看到的参数名/值永远是解码后的形态：WAF 若只看原始串，`%3Cscript%3E` 会被 PHP 还原成 `<script>`；注意 PHP 变量注册只解码一次，若 WAF 也解码一次再匹配，二次编码（`%253C`）在 PHP 侧只还原到 `%3C` 而不会变成 `<`，只有应用层随后再对参数解码/还原一次时才形成可利用差异。
- **变量名 `%00` 截断**：URL 解码后 `%00` 变成 NUL；随后 `php_register_variable_safe(var, ...)` 把 `var` 当 C 字符串使用，名称在 NUL 处截断，NUL 之后的内容被丢弃。值不同：代码使用 `val_len = php_url_decode(val, strlen(val))` 的返回值作为长度注册，所以值里的 NUL 不会截断（`var_dump` 显示实际长度）。WAF 看到的参数名是 `admin\0x`（或编码形式），PHP 注册的是 `admin`。
- **前导空格被忽略**：注册时 `while (*var_name==' ') { var_name++; }`，`%20foo`（或 `+foo`，`php_url_decode` 会把 `+` 转为空格）在 PHP 中是 `foo`，在按原名匹配的 WAF 看来是另一个参数。
- **名称中间空格和点转 `_`**：注册循环里 `if (*p == ' ' || *p == '.') *p='_';`，所以 `a.b=1`、`a b=1` 都注册为 `a_b`；WAF 按 `a.b` 看到的名称与业务实际读取的 `a_b` 不同。
- **未闭合 `[` 转 `_`**：遇到 `[` 时 PHP 按数组解析；找不到匹配 `]` 时执行 `*(index_s - 1) = '_'`，把 `[` 替换为 `_` 并按普通变量注册。例如 `c[=1`（无 `]`）注册为 `$_GET['c_']=1`，WAF 侧名称仍是 `c[`。
- **共同根因**：校验端（WAF/网关）与执行端（PHP SAPI）对同一段流量使用不同的解析语义；凡是规则绑定「参数名等于/包含某串」「值为某编码形态」的 WAF，都可以尝试用上述变换让两边分叉。POST body 与 Cookie 走同一变量注册逻辑，同样适用（Cookie 中 PHP 会做 URL 解码）。

## 触发条件

- WAF/前置过滤器按原始 query/body 或单次解码结果做参数名/值匹配，未按 PHP 的规范化语义归一化。
- 后端为 PHP（`$_GET/$_POST/$_COOKIE`），存在上述规范化行为（PHP 5.x/7.x 常见；具体版本建议本地验证）。
- 目标参数参与敏感逻辑（SQL 拼接、命令、文件操作、模板、鉴权判断等），WAF 规则原本用于拦截该参数。
- 攻击者可直接构造原始请求（curl/脚本），并能观察 WAF 放行/拦截差异。

## 利用步骤

1. 探测 WAF 规则边界：先发原始参数触发拦截，再分别尝试值编码（`%XX`）、双重编码（`%25XX`）、参数名变换，观察响应差异。
2. 值层绕过：WAF 只匹配原始串时直接对 payload 做一次 URL 编码；WAF 解码一次时，仅当应用层还会再解码一次才用二次编码（如 `%253C`、`%2527`），否则 PHP 变量注册这一层解码后仍是 `%3C`/`%27`，并不还原为 `<`/`'`。
3. 名称层绕过：对 WAF 重点匹配的参数名加前导空白（`%20`/`+`）、把中间字符换成 `.` 或改用未闭合 `[`，让 WAF 看到不同名称而 PHP 注册为业务键。
4. 截断绕过：`admin%00x=1` 形式发送，PHP 注册 `admin`；若 WAF 拒绝 `%00`，尝试其它名称变换。
5. 确认 PHP 实际收到的键值（响应差异、报错、回显），再承载 SQLi/命令/文件读取等第二阶段 payload。

## PoC

```bash
# 名称变换：admin%00x -> admin；a.b -> a_b；c[（未闭合）-> c_；%20d -> d
php -r 'parse_str("admin%00x=1&a.b=2&c[=3&%20d=4", $a); var_dump($a);'

# 值不被 %00 截断：string(3) "x\0y"
php -r 'parse_str("v=x%00y", $a); var_dump($a["v"]);'

# PHP 变量注册只解码一次：%253C 只还原到 %3C（不是 <）；二次编码需应用层再解码一次才可利用
php -r 'parse_str("q=%253Cscript%253E", $a); var_dump($a["q"]);'

# WAF 只匹配原始串时：一次编码即可让 PHP 还原出危险字符
curl "http://target/api?q=%3Cscript%3E"
```

说明：原文在 PHP 7.3.4 FPM 下用 `var_dump($_GET/$_POST/$_COOKIE)` 验证各变换，未针对具体 WAF 产品实战；名称/值变换与规则匹配方式强相关，需按目标实测。

## 变体与关联

- 关联：[[web-php-param-name-leading-space-parser-differential]]（前导空格规范化绕过 WAF 的实测案例，本卡覆盖其同类变换的完整清单与其它规范化行为）、[[web-php-query-string-get-parser-differential-upload]]（`QUERY_STRING` 与 `$_GET` 解析不一致导致同名参数不同值）、[[web-php-unicode-bidi-hidden-get-parameter]]（不可见 Unicode 参数名）。
- 变体：重复参数（后值覆盖前值）、`name[index]` 尾随字符、参数放在 POST body/Cookie 而 WAF 只查 GET 等同属「两套解析器」思路。
- 边界：WAF 若先按 PHP 语义规范化再做规则匹配、或直接拒绝含 NUL/空白/控制字符的参数名，这些变换失效；参数名白名单的应用层校验也能阻断。

## 检测与防御

- 检测：请求中出现 `%00`/`%2500`、参数名前导 `%20`/`%09`/`+`、名称含 `.` 或未闭合 `[`、同类参数以不同名称重复出现；WAF 放行但后端返回与参数语义一致的敏感结果。
- 防御：WAF 在规则匹配前按目标运行时（PHP）语义做统一归一化（URL 解码一次、去前导空白、名称字符替换），并对原始串与解码串都做检测；拒绝参数名含 NUL/控制字符/空白/点/方括号的请求。
- 防御：应用层对参数名做显式白名单与类型校验，避免把用户输入拼入 SQL/命令/模板；部署 RASP 监控危险 sink，作为 WAF 被绕过的后置防线。
- 响应：审计日志关联「异常参数名形态 + 敏感 sink 调用」，对可疑请求做回放确认。
