---
id: web-php-strpos-blacklist-first-byte-weak-compare-bypass
title: PHP strpos 黑名单真值判断缺陷：被禁字符放首位时返回 0 被当 false 绕过
type: scenario
domain: web
path: web/php
technique: php-strpos-truthiness-blacklist-bypass
aliases:
- strpos 0 == false
- strpos 黑名单绕过
- 字符过滤首位绕过
- PHP 弱比较过滤绕过
- 单引号放第一位
tags:
- web
- php
- filter-bypass
- weak-typing
- strpos
- blacklist
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V801
  verified_at: '2026-11-15T04:48:09+08:00'
  notes: 已对照原文正文与PHP源码截图核对；过滤集修正为含单引号（源码 \' 转义）并补全px2检查；strpos返回值语义正确；未实跑
---

## 一句话结论

PHP 安全过滤代码用 `if (strpos($input, $bad))` 判断是否命中黑名单字符时，`strpos` 在字符位于输入第 0 位会返回整数 0，而 0 在布尔判断中为 false，于是「把被禁字符放在参数最前面」即可让该字符通过所有这类检查，进而完成 XSS/SQLi 等注入。

## 原理

- `strpos($haystack, $needle)` 返回值有两种语义：找到时返回首次出现的**下标**（从 0 开始），找不到时返回布尔 `false`。
- 常见错误写法 `if (strpos($input, $char)) { 拒绝 }` 依赖真值判断：命中的下标为 0 时 `0` 是 falsy，与「没找到」的 false 无法区分，检查被绕过。
- 字符黑名单通常逐字符循环检查，只要任一位置命中就拦截；攻击者把目标字符放在参数第一位，`strpos` 恒返回 0，循环中该字符永远被判为「不存在」。
- 同理，`strpos(...) == false` 的宽松比较也会把 0 判成等于 false；必须用 `=== false` 或 `!== false` 才能区分。此缺陷与 PHP 版本无关（是返回值语义误用，不是 PHP 8 字符串-数字比较变更）。

## 触发条件

- 服务端用 PHP `strpos`（或 `stripos`、`array_search` 等返回 0 与 false 两种语义的函数）做黑名单检查，且未使用 `===`/`!==` 严格比较。
- 检查对象是攻击者可控参数，且该字符被放在第 0 位时不影响后续利用（如引号放在 JS 字符串闭合的起始位置）。
- 命中后的拒绝逻辑只依赖该真值判断，没有其他等效校验。

## 利用步骤

1. 阅读过滤代码，确认黑名单循环形如 `if (strpos($_GET['x'], $bad[$i]) || ...) { die; }`，没有 `!== false`。
2. 选定需要放行的被禁字符（如单引号），把它放到参数最前面。
3. 正常构造注入 payload，使该字符处于首位即可，例如 JS 字符串上下文用 `';alert(12345);'`。
4. 观察不再触发 error 分支、payload 被执行；对 SQLi/命令拼接等其它黑名单同样适用。

## PoC

过滤代码（缺陷形态）：

```php
$pxguolv = '><+*/&|\'^%!?';
for ($x = 0; $x < strlen($pxguolv); $x++) {
    if (strpos($_GET["px"], $pxguolv[$x]) || strpos($_GET["px1"], $pxguolv[$x]) || strpos($_GET["px2"], $pxguolv[$x])) {
        echo '<script>alert("error input!")</script>';
        return false;
    }
}
```

绕过请求（单引号位于 px 首位，strpos 返回 0 被当 false）：

```text
?px=';alert(12345);'&px1=1&px2=2
```

页面把 px 拼进 `var px202012='<px>';`，最终执行 `var px202012='';alert(12345);'';`。

## 变体与关联

- 同类错误：`strpos($s,$n) == false`、`strpos($s,$n) != true`、`array_search($x,$list)` 返回 0 被当 false、`strrpos` 等。
- 与 SSRF 前缀白名单 `strpos($url, $prefix) === 0` 的区别：那里用严格比较判「开头」，本卡是黑名单用真值判断被「开头」反杀，参见 `web-generic-ssrf-hostname-subdomain-prefix-allowlist-bypass`。
- 与 PHP 弱比较类卡（`==` 宽松比较、0e 魔术哈希等）同属弱类型陷阱，但根因是函数返回值三态（0/false/正数）被两态布尔化。

## 检测与防御

- 所有 `strpos`/`stripos`/`array_search` 判断改为显式比较：`strpos($input, $bad) !== false`。
- 过滤逻辑改用白名单与上下文编码（HTML 实体、`json_encode`），不要逐字符黑名单。
- 代码审计时全库搜索 `if (strpos(`、`== false`、`!= false` 等模式，配合污点分析确认参数是否用户可控。
