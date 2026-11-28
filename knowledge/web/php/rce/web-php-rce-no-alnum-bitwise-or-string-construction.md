---
id: web-php-rce-no-alnum-bitwise-or-string-construction
title: PHP 无字母数字 webshell：允许按位或时用等长字符串按位或构造函数名与参数
type: scenario
domain: web
path: web/php/rce
technique: php-no-alnum-bitwise-or-string-construction
aliases:
- 按位或构造 webshell
- 字符串按位或绕过
- 用 | 运算构造 system
- 无字母数字 或运算
- ctfshow RCE 无字母数字
tags:
- php
- rce
- eval
- no-alnum
- bitwise-or
- waf-bypass
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:17:48+08:00'
  notes: 已对照原文与图01-14核对：黑名单 /[0-9]|[a-z]|\^|\+|\~|$|\[|\]|\{|\}|\&|\-/i 与转发脚本按位或求字符对、payload 形如 ('A'|'B')('C'|'D') 均与原文一致；PHP 字符串按位或语义（ab|cd=cf）正确。dedup 除自身外均 related/new（异或、自增、NAN/INF 等非同链）。原文未标注版本，未设置 affected_versions。未验证点：原文对该挑战仅称『执行后即可得到flag』，无成功截图，卡片已注明需按实际过滤复算 payload。
---

## 一句话结论

当 `eval("echo($c);")` 的黑名单禁掉数字、字母以及 `^ + ~ $ [ ] { } & -` 等符号、但放行 `|`、引号和括号时，可以构造 `('a1'|'a2')('b1'|'b2')` 形式：PHP 对两个等长字符串做按位或（逐字节 OR），两个由「未被过滤的符号」组成的字符串分别 OR 出函数名 `system` 和参数 `cat flag.php`，表达式结果再被当作函数调用执行命令。

## 原理

- **PHP 字符串按位运算**：当 `|` 两侧都是字符串时，PHP 对两个字符串逐字节做 ASCII 按位或，结果仍是字符串（两侧长度不等时按较短者截断）。例如两个由符号组成的等长串可以 OR 出任意目标字符序列，只要每个目标字节都能由某一对「允许字符」按位或得到。
- **表达式即可调用**：PHP 7 的语法允许 `(expr)(args)`，即先求值括号内表达式得到 callable 字符串（如 `system`），再以 `(args)` 调用；因此 `('..'|'..')('..'|'..')` 等价于 `system('cat flag.php')`。
- **过滤的盲区**：黑名单只检查输入中是否出现字母数字与特定运算符，而组合表达式里的每个字符都来自允许集合；字母数字是在运行时由按位或「算」出来的，过滤器从未见过它们。
- **求解方法**：先用与题目相同的正则遍历 0-255，收集所有未被过滤的字符；再对目标字符串 `system` 与 `cat flag.php` 的每个字节，在允许字符集合里找一对 `(i, j)` 满足 `i | j == 目标字节`，把每对的首字符拼成串 A、次字符拼成串 B；最终 payload 为 `('A'|'B')('C'|'D')`。
- **与异或/自增的关系**：若 `^` 未被过滤可用异或（`'#'^'|'` 得 `_`）构造同样效果；若允许字母自增（`++`）、`(0/0)` 等则可用自增或 NAN/INF 手法。按位由 `|` 只是同一思想的另一种可用运算符。

## 触发条件

- 存在 `eval` 等动态求值入口，且求值内容前有字符黑名单。
- 黑名单未禁 `|`、单/双引号、括号，且至少存在足量可组合的符号字符（如 `!`、`#`、`%`、`*`、`.`、`/`、`:`、`<`、`=`、`>`、`?`、`@`、`\`、`_` 等）。
- PHP 版本支持 `(expr)(args)` 调用形式（PHP 7 起；原文靶场为 PHP 7 系）。
- 目标函数与命令所需字符都能被允许字符对按位或覆盖。

## 利用步骤

1. 用题目正则遍历 ASCII 0-255，得到未被过滤的字符集合。
2. 对目标字符串（函数名 + 参数）每个字节做两两配对搜索，记录可 OR 出该字节的字符对。
3. 把每对的两个字符分别拼接，得到两个等长字符串 A、B（函数名）和 C、D（参数）。
4. 提交 `c=('A'|'B')('C'|'D')`；在 `eval("echo($c);")` 中表达式先算出 `system`，再调用并输出命令结果。
5. 若某字符无解，换用其他 sink（如反引号需要能构造出 `` ` ``）或结合其他未过滤运算符（异或、自增）混合构造。

## PoC

最小化说明性示例（真实 payload 需按目标允许字符集求解）：

```php
// PHP 中两个等长字符串逐字节 OR
var_dump(('ab'|'cd'));   // string(2) "cf"
// PHP 7 中表达式结果可被调用
('system')('id');
```

待提交形态：

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

c=('A'|'B')('C'|'D')
```

其中 `('A'|'B')` 求出 `system`，`('C'|'D')` 求出 `cat flag.php`；原文用 Python 按同一思路求解字符对后执行得到 flag，但未给出该挑战的成功截图，本题型需按实际过滤规则复算 payload。

## 变体与关联

- 同一思路的运算符变体：`^` 异或见 [[ctf-web-php-double-eval-xor-backtick-command]]；自增构造见 [[web-php-rce-no-alnum-self-increment-variable-function]]；NAN/INF 与长度压缩见 [[web-php-rce-no-alnum-nan-inf-length-compression]]。
- 若禁 `|` 但允许 `&`，同样可用逐字节 AND 求解（PHP 字符串按位与）。
- 若允许 `~`，可对已知字符串取反再构造；若全部按位运算符被禁，考虑自增、`(0/0)`、数组/字符串类型转换等路径。

## 检测与防御

- **根除**：不要 eval 用户输入；用白名单函数/模板替代动态求值。
- **过滤**：若必须做字符过滤，不能只做黑名单；同时禁用危险函数（`disable_functions`）并限制 `eval` 的使用。
- **检测**：请求中出现大量符号组成的 `('...'|'...')('...'|'...')` 形态、eval 参数含 `|` 与引号组合、响应出现命令输出时告警；对 CTF/训练环境之外的生产系统直接拦截 eval 型参数。
