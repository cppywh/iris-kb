---
id: web-php-deserialization-areserialz-int-string-strict-loose-bypass
title: AreUSerialz：__destruct 用 === 重置、process 用 == 分支，整数 2 同时躲过重置并进入 read
type: scenario
domain: web
path: web/php/deserialization
technique: php-unserialize-strict-loose-comparison-reset-bypass
aliases:
- 网鼎杯 2020 青龙组 AreUSerialz
- op=2 绕过 destruct 重置
- 强等于与弱等于类型混淆
- FileHandler 反序列化任意文件读取
tags:
- php
- deserialization
- type-juggling
- loose-comparison
- strict-comparison
- file-read
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:14:17+08:00'
  notes: 已对照原文与图11-14核对：FileHandler 三个 protected 属性、process 用 == 分支、__destruct 用 === "2" 重置、read 走 file_get_contents；is_valid 限 32-125 可打印字符，整数 op=2 序列化为 i:2 躲过重置并进 read；图13 payload 与卡内 PoC 的 O:11 串一致；dedup 的 merge 为自命中，其余候选（weak-compare-bool-true 等）为不同类型混淆链；CTF 题原文未标记受影响版本；PoC 未独立执行
---

## 一句话结论

当同一个 `op` 属性在 `__destruct` 里用 `=== "2"` 判断后重置、在 `process()` 里却用 `== "2"` 判断分支时，把 `op` 反序列化成整数 `2` 即可：`2 === "2"` 为假使重置被跳过，`2 == "2"` 为真使流程进入 `read()`，从而用可控 `filename` 读取任意文件（配合 `php://filter` 输出源码/flag）。

## 原理

- 源码逻辑（网鼎杯 2020 青龙组 AreUSerialz）：`FileHandler` 有三个受保护属性 `op`、`filename`、`content`；`process()` 在 `op == "1"` 时写文件、`op == "2"` 时调用 `read()` 并输出；`read()` 执行 `file_get_contents($this->filename)`；`__destruct()` 中先执行 `if ($this->op === "2") $this->op = "1";` 再清空 `content` 并调用 `process()`。
- 攻击目标是进入 `read()`。若把 `op` 设为字符串 `"2"`，`__destruct` 里 `"2" === "2"` 成立，`op` 会被重置为 `"1"`，最终走写文件分支。
- 若把 `op` 设为整数 `2`（序列化为 `i:2;`），严格比较 `2 === "2"` 因类型不同为假，重置不执行；随后宽松比较 `2 == "2"` 会先把字符串转为数字，结果相等，于是进入 `read()`。
- 入口还有 `is_valid()`：逐字符要求 `ord` 在 32~125 之间，即全 payload 必须是可打印字符。受保护属性正常的序列化名含 `\x00*\x00`（空字节），会被过滤；因此 payload 用公有字段名 `op`/`filename`/`content` 书写——PHP 7.1+ 的 `unserialize()` 会把与声明属性同名的公有名直接写进 protected 槽（见关联卡）。
- `filename` 用 `php://filter/read=convert.base64-encode/resource=flag.php`，同样全是可打印字符，且能把源码以 Base64 回显出来。

## 触发条件

- 存在用户可控的 `unserialize()` 入口，且入口过滤不允许空字节/`%00`（本例 `is_valid` 只允许可打印字符）。
- 目标类的某个开关属性在两条代码路径上分别使用 `===` 与 `==` 比较，且严格比较分支起“安全重置”作用、宽松比较分支才进入危险操作。
- PHP ≥ 7.1，使公有字段名可以命中类中声明的 protected/private 属性。
- 危险操作可读取攻击者指定路径（`file_get_contents`、`include` 等）。

## 利用步骤

1. 审计源码，找出对同一属性同时出现 `===` 与 `==` 的两处判断，确认“用严格比较做重置、用宽松比较放行”的错位。
2. 选择能通过宽松比较、但严格比较失败的类型：目标字符串 `"2"` 对应整数 `2`；目标字符串 `"1"` 对应整数 `1`。
3. 按公有字段名构造对象，`op` 用 `i:2;`，`filename` 设为 `php://filter/read=convert.base64-encode/resource=<目标文件>`，避免 `\x00` 通过入口过滤。
4. 提交序列化串，触发 `__destruct → process → read`，Base64 解码响应得到文件内容。

## PoC

```php
<?php
class FileHandler { public $op; public $filename; public $content; }
$o = new FileHandler();
$o->op = 2; // 整数，不是字符串 "2"
$o->filename = 'php://filter/read=convert.base64-encode/resource=flag.php';
$o->content = '';
echo serialize($o);
```

输出（可直接放入 `?str=`）：

```text
O:11:"FileHandler":3:{s:2:"op";i:2;s:8:"filename";s:57:"php://filter/read=convert.base64-encode/resource=flag.php";s:7:"content";s:0:"";}
```

说明：结构复现的通用 payload，路径与字段名按目标源码调整；不访问、不执行。

## 变体与关联

- 变体：把整数换成其他满足 `$v == "2"` 的值（如 `2.0`、`true` 视上下文），核心是找“严格比较不成立、宽松比较成立”的类型。
- 变体：若严格比较分支不是重置开关、而是权限判断，同样可用该类型错位绕过；反向情形（严格判断放行、宽松分支危险）也可用整数/浮点/布尔制造差异。
- 关联：[[web-php-deserialization-weak-compare-bool-true]]（同为类型混淆，但用布尔 `true` 过 `==` 字符串比较）；[[web-php-deserialization-public-name-private-property-assign]]（本卡用公有字段名绕过可打印字符过滤的底层机制）。
- 边界：入口若能阻止 `i:` 类型或强制校验属性类型，或两处比较都改为 `===`，本路径失效。

## 检测与防御

- 检测：代码审计搜索同一属性同时参与 `===` 与 `==` 的位置；请求参数中出现 `i:2;` 等非字符串类型值；`unserialize` 输入含 `php://filter`。
- 防御：安全判断统一使用 `===` 并显式做类型校验（如 `is_string`/白名单取值）；不在 `__destruct` 中依据可反序列化属性执行文件操作；对 `unserialize` 使用 `allowed_classes` 白名单，优先改用 JSON。
- 加固：读取路径做白名单校验并禁止 `php://` 等包装器；`file_get_contents` 的路径不要直接来自反序列化对象。
