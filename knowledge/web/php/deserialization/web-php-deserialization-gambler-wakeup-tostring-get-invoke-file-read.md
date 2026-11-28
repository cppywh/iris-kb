---
id: web-php-deserialization-gambler-wakeup-tostring-get-invoke-file-read
title: PHP POP 链：__wakeup 的 echo 触发 __toString，__toString 读数组深层属性触发 __get，__get 变量函数调用触发 __invoke 用 file_get_contents 读 flag
type: scenario
domain: web
path: web/php/deserialization
technique: php-pop-chain-wakeup-echo-tostring-get-variable-function-invoke-file-read
aliases:
- 赌徒 POP 链
- __wakeup echo 对象触发 __toString
- __get 变量函数调用触发 __invoke
- 自引用使属性等于自身触发 __invoke
- file_get_contents 读 flag
tags:
- php
- deserialization
- pop-chain
- magic-methods
- wakeup
- tostring
- get
- invoke
- file-read
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V849
  verified_at: '2026-11-16T06:35:14+08:00'
  notes: 已对照 10279 原文全文与 2 图核对：入口 unserialize($_GET['hello'])、Start.__wakeup 经 _sayhello echo 触发 Info.__toString、->ffiillee 触发 Room.__get、$function() 自引用(r:4)触发 Room.__invoke、Get_hint 用 file_get_contents+base64 读 /flag，类结构与序列化串均与原文一致；本地 PHP 7.3 复跑 payload，链路按 toString→get:ffiillee→invoke→hint 完整触发并回显。已修正 PoC 中 Room 误加 public $filename='/flag' 会导致序列化串多出属性、与文中串不符的问题（改为仅 public $a，服务端类默认 filename=/flag 生效后本地生成串与原文完全一致）。dedup top 候选 web-php-deserialization-wakeup-pregmatch-tostring-get-invoke-read 为异题：触发点 preg_match、is_callable 白名单、highlight_file+realpath 终点，与本卡 echo 触发/变量函数/file_get_contents 终点不同，保留成立；dup-scan.json 无涉及本篇 pair；CTF 题解无组件版本标记，affected_versions 留空正确。
---

## 一句话结论

当 `__wakeup()` 里 `echo` 一个对象属性、`__toString()` 在数组键上继续读对象的不存在属性、`__get()` 把属性当变量函数 `$function()` 调用、`__invoke()` 里用 `file_get_contents()` 读文件并 base64 回显时，可以把反序列化入口按 `Start.__wakeup → Info.__toString → Room.__get → Room.__invoke` 串成 POP 链，用一条序列化串直接读出 `/flag` 并拿到 base64 明文；其中 `__get` 与 `__invoke` 可落在同一个类上，靠属性自引用让 `$this->a()` 再次进入本类 `__invoke`。

## 原理

- 起点：`unserialize($_GET['hello'])` 还原对象后自动调用 `__wakeup()`。`Start::__wakeup()` 执行 `$this->_sayhello()`，而 `_sayhello()` 里 `echo $this->name;`——`echo` 要求字符串，`name` 若是对象，PHP 自动调用该对象的 `__toString()`。
- 第二跳：`Info::__toString()` 返回 `$this->file['filename']->ffiillee['ffiilleennaammee']`。`file['filename']` 指向 `Room` 对象，而 `Room` 并没有 `ffiillee` 属性，读取不可访问属性触发 `Room::__get('ffiillee')`；`['ffiilleennaammee']` 是对 `__get` 返回值再取数组键，`__get` 返回后还会继续做数组访问，因此 `__get` 内必须真正完成调用并返回。
- 第三跳：`Room::__get()` 取 `$function = $this->a; return $function();`。`a` 属性若是一个实现了 `__invoke()` 的对象，`$function()` 就是对象调用语法，触发该对象的 `__invoke()`。本题把 `a` 指向 `Room` 自身（序列化里用 `r:` 自引用），于是绕开“再找一个可调用类”的成本。
- 终点：`Room::__invoke()` 调 `Get_hint($this->filename)`，内部 `base64_encode(file_get_contents($file))` 并 `echo`。`filename` 可控，直接设 `/flag` 即可读文件；base64 用于在 HTTP 响应里避免二进制/换行截断。
- 根因：`unserialize` 只还原对象图，不限制属性指向；魔术方法在语言层动作（`echo`、读未定义属性、对象当函数调用）发生时自动执行，攻击者用属性把这些自动触发点连成链，最终到达代码里本就存在的文件读取 sink。

## 触发条件

- 存在用户可控的 `unserialize()` 入口（本例 GET 参数），且相关类可被实例化（无 `allowed_classes` 白名单限制）。
- 链上魔术方法同时存在：`__wakeup`（起点）、`__toString`（字符串化）、`__get`（未定义属性）、`__invoke`（对象当函数调用）。
- 各跳内部有可被对象图控制的属性访问/变量函数调用；终点存在 `file_get_contents`、`highlight_file`、`include` 等文件读取 sink，且路径可由属性控制。
- `__wakeup` 内没有对属性做严格类型校验或提前 `throw`/`die` 阻断。

## 利用步骤

1. 审计源码列出所有魔术方法，标出每个方法的触发动作（`echo`、字符串函数、未定义属性读取、`$obj()`）和内部属性消费点。
2. 从入口 `unserialize` 开始选起点：本例是 `__wakeup`（反序列化即触发，不依赖对象销毁时机）。
3. 顺着属性访问画边：`__wakeup` 的 `echo $this->name` → `__toString`；`__toString` 的 `->ffiillee` → `__get`；`__get` 的 `$function = $this->a; $function()` → `__invoke`。
4. 若 `__get` 所在类自身实现了 `__invoke`，直接把该属性序列化为对自身的引用（`r:`），省去额外类。
5. 终点类里设好读取路径属性（如 `filename=/flag`），按类定义在本地生成序列化串并 URL 编码提交。
6. 响应对 base64 解码即得文件内容；若被 HTML 转义或截断，检查 `echo` 前后拼接。

## PoC

按目标类结构最小构造：

```php
<?php
class Start { public $name; }
class Info  { public $file; }
class Room  { public $a; }   // 服务端 Room 自带 public $filename='/flag'，payload 不写该属性，反序列化后取类默认值

$p = new Start();
$L = new Info();
$r = new Room();
$p->name = $L;                        // __wakeup 的 echo -> Info::__toString
$L->file = ['filename' => $r];        // __toString 读 ->ffiillee -> Room::__get
$r->a = $r;                           // __get 的 $this->a() -> 自身 __invoke
echo serialize($p);
```

生成的串形如：

```text
O:5:"Start":1:{s:4:"name";O:4:"Info":1:{s:4:"file";a:1:{s:8:"filename";O:4:"Room":1:{s:1:"a";r:4;}}}}
```

提交 `?hello=<URL 编码后的串>`，`Room::__invoke` 读取 `/flag` 并回显 base64，解码即得 flag。若 `__get` 的返回不再被当作数组访问，可把 `->ffiillee` 换成任意未定义属性名，效果相同。

## 变体与关联

- 起点变体：`__wakeup` 里的 `echo` 可换成 `preg_match`、字符串拼接、`strlen` 等任何要求字符串的操作；`__destruct` 同理可做链头。
- 中间跳变体：`__toString` 里的未定义属性访问可换成 `__call`（调未定义方法）、`__set`（写不可见属性）；`__get` 里的 `$function()` 可换成 `call_user_func($this->a, ...)` 或 `is_callable` 后调用。
- 自引用技巧：当同一类同时实现 `__get` 与 `__invoke` 时，用 `r:` 引用把属性指回自身是最短链；部分 PHP 版本/过滤对 `r:` 敏感时，可改为两个同类的独立对象。
- 终点变体：`file_get_contents`+`base64_encode` 换成 `highlight_file`、`readfile`、`include` 可读源码/执行；换成 `system`/`eval` 即 RCE。
- 关联：[[web-php-deserialization-wakeup-pregmatch-tostring-get-invoke-read]]（同为 `__wakeup→__toString→__get→__invoke` 四跳读文件，触发点用 `preg_match`、中间用 `is_callable`）；[[web-php-deserialization-destruct-tostring-get-invoke-call-user-func]]（`__destruct→__toString→__get→__invoke` 到 `call_user_func`）；[[web-php-deserialization-magic-chain-eval-wakeup-bypass]]（通用魔术链到 eval）。
- 边界：`unserialize` 使用 `allowed_classes` 白名单、`__wakeup` 做属性类型校验、或终点的路径被 `realpath`+白名单锁死时，本链失效。

## 检测与防御

- 检测：请求参数出现 `O:`、`a:`、`r:` 等序列化结构，且类名与业务接口无关；反序列化后进程出现对 `/flag`、`/etc/passwd` 等敏感路径的 `file_get_contents` 调用；响应出现 base64 大段字符串。
- 防御：禁止对用户输入直接 `unserialize`，改用 JSON；必须反序列化时用 `unserialize($s, ['allowed_classes' => [...]])` 白名单并校验属性类型；避免在魔术方法中做变量函数调用、动态属性访问和文件读取。
- 加固：文件读取路径使用常量白名单；`open_basedir` 限制可读范围；Web 进程降权，敏感文件不可读；对入口参数做序列化特征检测与长度限制。
