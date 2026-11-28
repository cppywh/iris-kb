---
id: web-php-rce-concat-array-error-handler-uaf-fake-closure-zif-system
title: 'PHP concat 数组触发 error_handler 释放数组的 UAF（bug #81705）：伪造 zend_closure 调 zif_system 绕过 disable_functions'
type: scenario
domain: web
path: web/php/rce
technique: php-concat-array-error-handler-uaf-fake-closure-disable-functions
aliases:
- PHP concat UAF
- $arr .= [0] UAF
- PHP bug 81705
- PHP 7.3-8.1 disable_functions bypass
- 伪造 zend_closure
- zif_system
- standard 模块函数表
tags:
- php
- uaf
- concat
- error-handler
- zend
- disable-functions
- fake-closure
- zif-system
- memory-corruption
- rce
cve: []
severity: high
confidence: medium
affected_versions: PHP 7.3 - 8.1（原文：利用脚本适用于 2022-01-07 前发布的所有 7.3-8.1 版本）
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:58:27+08:00'
  notes: 已对照全文与8张图核对：最小POC $my_var.= [0]+error_handler重赋值、ZEND_ASSIGN_DIM_OP ext=8→concat_function→zval_get_string_func(IS_ARRAY)→zend_error→回调释放_zend_array(96B)与Bucket区(约320B bin16)、str_repeat 255字节抢占、结果'Array'+'A'*66 zval写回op1位置、$buf+16泄露zend_string地址、free()释放abc后Helper对象重叠、helper->a zval.value改addr-0x10+strlen任意读、closure_ce向前0x10步进扫zend_module_entry(0xA8/zend_api集合/standard)取functions[+0x28]找system(0x6d6574737973)、拷贝0x138字节zend_closure+type=1+handler偏移7.x=0x68/8=0x70、改helper->b调zif_system均与原文一致。affected_versions按原文脚本头PHP7.3-8.1(2022-01-07前)设置正确。dedup对比PHP8 Serializable UAF/Backtrace UAF/ASSIGN_DIM副作用UAF为不同原语与版本，判新增成立；dup-scan未涉及。原文无命令回显截图，confidence medium合理。未运行exploit。
---

## 一句话结论

PHP 7.3–8.1 中把数组与字符串做 `.=` 时，引擎会先对数组调用 `zval_get_string` 触发 "Array to string conversion" 错误；若 `set_error_handler` 在回调里重新赋值该数组，数组的 `zend_array` 与 Bucket 内存被释放而 concat 仍继续使用原操作数，形成 UAF。利用错误回调中同尺寸字符串抢占被释放的 Bucket 空间，可让用户字符串覆盖 zval 位置，取得堆泄露与相对读写，最终把伪造的 `zend_closure` 的 handler 指向 standard 模块里的 `zif_system`，在 `disable_functions` 禁用命令函数的情况下执行系统命令。

## 原理

- **UAF 触发路径**：`$arr[1] .= <string>` 编译为 `ZEND_ASSIGN_DIM_OP`（extended_value=8，即 `concat_function`）。此时 op1 是数组元素 `$arr[1]`（空数组 `[]`），op2 是字符串；`concat_function` 调 `zval_get_string_func(op1)`，发现是 IS_ARRAY 就 `zend_error` 报 "Array to string conversion"，同步调用用户注册的错误处理函数。
- **错误回调里的释放**：回调中执行 `$arr = 2` 之类的重新赋值，`$arr` 原数组的引用计数归零，`zend_array_destroy` 释放 `_zend_array`（约 96 字节，small bin 9）以及 arData/Bucket 区（packed 数组 2 个索引 cell + 8 个 Bucket，含调试头约 320 字节，small bin 16）。随后回调里 `str_repeat("\x00", 255)` 申请 255 字节字符串（zend_string 头 0x18 + 内容 256 + 调试信息，正好落入同一 320 字节规格），抢占刚释放的 Bucket 区。
- **悬垂写变成泄露**：错误处理返回后 `concat_function` 继续执行；此时 op1 已被替换为 interned 字符串 "Array"，拼接结果 `'Array'+'A'*66` 的 zval 被写回 op1 原来的位置（落在攻击者 `$buf` 字符串内容内）。读取 `$buf` 偏移 16 处 8 字节即得到结果字符串的 zend_string 地址，同时该位置可被 `$buf` 改写，形成"字符串内容覆盖 zval"的读写入口。
- **相对读写与对象重叠**：利用第二次同类 UAF（`free()`）把预测地址上的 `$this->abc` 字符串释放，并立即分配同尺寸的 `Helper` 对象，使 `abc` 的 zend_string 与对象的 `_zend_object` 结构重叠：`abc` 可读出对象 gc/handle/ce/handlers/properties 等字段（相对读），`abc` 的字节写入可改对象字段（相对写）。
- **任意读**：把 `helper->a` 的 zval.value 改成 `addr - 0x10`，再取 `strlen($this->helper->a)`——`len` 位于 zend_string 偏移 0x10，于是读到 `addr` 处的 8 字节（可用掩码取 4/8 字节），得到任意地址读取。
- **定位 zif_system**：由 `helper->b`（闭包）的 `_zend_object.ce` 得到 closure 的 `zend_class_entry`，从该地址向前按 0x10 步进扫描 `zend_module_entry`：校验 size=0xA8、zend_api ∈ {20180731,20190902,20200930,20210902}、name 指针指向 "standard"，命中后取 `module_entry->functions`（`zend_function_entry[]`）；遍历函数表，按名字匹配 `system`（小端 0x6d6574737973），其 `handler` 字段即 `zif_system` 地址。
- **伪造闭包调用**：真正的 `zend_closure` 无法直接改（在 abc 前面，超出可写范围），于是把 312 字节的 `zend_closure` 拷贝到 abc 之后的连续 128 字节块（实际非法占用约 3 个块），把 `zend_internal_function.type` 改为 1（内部函数）、`zif_handler` 改为 `zif_system`（偏移 PHP 7 为 +0x68、PHP 8 为 +0x70），再把 `helper->b` 的 zval 指针改指向假闭包，`($this->helper->b)($cmd)` 就会以 `zif_system(cmd)` 执行命令（第一个参数为命令字符串），不经过用户态 `disable_functions` 检查。调用后恢复指针避免进程崩溃。
- **版本与边界**：公开利用脚本面向 2022-01-07 前发布的所有 PHP 7.3–8.1 版本（*nix 64 位），依赖具体版本的 Zend MM 规格与结构偏移；Windows、32 位或已修复版本需重新适配。

## 触发条件

- 目标为 PHP 7.3–8.1（*nix 64 位），且攻击者能执行任意 PHP 代码（WebShell、文件包含、CTF/受限执行环境）。
- 目标启用了 `disable_functions`（通常禁用 `system`/`exec`/`shell_exec` 等），但没有 seccomp/AppArmor 等会阻断内存破坏利用的更强隔离。
- `set_error_handler` 可用（未被禁用），且能在错误回调里重新赋值/删除参与 `.=` 的数组。
- 进程内存在 standard 模块（默认存在），64 位地址与固定结构布局可用。

## 利用步骤

1. 用最小 POC 确认 UAF：`$my_var = str_repeat("a",1); set_error_handler(function() use(&$my_var){ $my_var = 0x123; }); $my_var .= [0];`，在调试器里观察 `$my_var` 原数组内存被释放后仍被 concat 使用。
2. 堆风水：先批量分配同尺寸字符串（如 10 组 `STRING_SIZE` 与 `HT_STRING_SIZE`）稳定 320 字节 bin 的分配顺序。
3. 执行 `heap_leak()`：触发 concat UAF 并让错误回调用 255 字节字符串覆盖释放的 Bucket 区，从返回的字符串偏移 16 处读出 `'Array'+'A'*66` 的 zend_string 地址，推算后续对象地址（`abc_addr = concat_str_addr + CHUNK_SIZE`）。
4. 执行 `free($abc_addr)`：用同样的 UAF 把预测地址的 `$this->abc` 字符串释放，然后 `new Helper` 占用同尺寸块，使 `abc` 与 `_zend_object` 重叠；读取 handlers（偏移 0）、`helper->b` 闭包指针（偏移 0x20）。
5. 读取闭包 `ce`（+0x10），向前扫描 `zend_module_entry` 找到 standard 模块，遍历 `zend_function_entry` 找到 `system` 的 `zif_handler`。
6. 拷贝真实 `zend_closure`（0x138 字节）到 `abc` 之后的伪造位置，写 `type=1`、`handler=zif_system`，把 `helper->b` 指向假闭包。
7. 调用 `($this->helper->b)($cmd)` 执行命令（示例 `uname -a`），随后恢复 `helper->b` 指向原闭包并 unset，避免析构时崩溃。
8. 若有内存泄漏/残留，进程可能不稳定；正常退出即可。

## PoC

```php
<?php
// 1) 最小 UAF 触发：错误回调中把数组变量改掉，原数组被释放后 concat 仍使用它
$my_var = str_repeat("a", 1);
set_error_handler(function() use (&$my_var) {
    $my_var = 0x123;
});
$my_var .= [0];
?>
```

```php
// 2) 利用脚本关键步骤（结构不全，仅示关键常量与伪造闭包）
const CHUNK_DATA_SIZE = 0x60;
const CHUNK_SIZE = CHUNK_DATA_SIZE + 0x20;   // 调试构建下 0x80
const STRING_SIZE   = CHUNK_DATA_SIZE - 0x18 - 1;  // 47
const HT_SIZE       = 0x118;
const HT_STRING_SIZE = HT_SIZE - 0x18 - 1;   // 255，用于抢占 Bucket 区

// heap_leak(): $arr[1] .= alloc(...) 触发 UAF，回调中 $arr = 2; $buf = str_repeat("\x00", HT_STRING_SIZE);
// 返回的 $buf 偏移 16 处即 'Array'+'A'*66 的 zend_string 地址

// free($abc_addr): 同样手法用 pack("Q*", 0xdeadbeef, 0xcafebabe, $addr) 填充被释放的 arData，
// 使 abc 字符串被 free；随后 new Helper 占回同一块。

// 任意读：read($addr){ rel_write(0x10, $addr - 0x10); return strlen($this->helper->a); }

// 伪造闭包（拷贝真实 zend_closure 0x138 字节到 fake_closure_off=0x70）
$handler_offset = PHP_MAJOR_VERSION === 8 ? 0x70 : 0x68;
$this->rel_write($fake_closure_off + 0x38, 1, 4);          // type = ZEND_INTERNAL_FUNCTION
$this->rel_write($fake_closure_off + $handler_offset, $zif_system);
$this->rel_write(0x20, $abc_addr + $fake_closure_off + 0x18); // helper->b -> fake closure
($this->helper->b)($cmd);                                   // zif_system($cmd)
```

- 完整脚本通过 10 轮堆风水 + concat UAF 泄露 + Helper 对象重叠实现任意读，再定位 `zif_system` 并伪造闭包；原文逐段分析了每条内存访问，未给出命令回显截图（分析发布时未在目标上复跑）。

## 变体与关联

- 关联：[[binary-pwn-php-zend-assign-dim-side-effect-uaf-arbitrary-rw]] 是同为 `ZEND_ASSIGN_DIM_OP` 错误回调副作用的另一条 UAF（undefined notice 触发 resize/reassign），给出 fakeZval/php://memory 任意读写原语但未公开完整 RCE；本卡是 concat 数组触发、带完整 `zif_system` 伪造闭包链。
- 关联：[[web-php-rce-uaf-memory-corruption-disable-functions-bypass]]（PHP 8 Serializable var_hash UAF → 伪造对象 handler 调 system）与 [[web-php-rce-php7-backtrace-uaf-disable-functions-bypass]]（Bug #76047 debug_backtrace UAF，蚁剑插件）是同一最终目标（绕过 disable_functions）的不同内存破坏原语。
- 变体：把销毁数组换成删除引用/覆盖引用计数；错误回调内也可用 `unset` 配合 array 引用触发释放。其他错误触发点（`__toString`、类型转换）也可能与回调副作用组合。
- 边界：PHP 版本/位数/操作系统与 Zend MM 布局不匹配时偏移失效；已修复该 bug 的版本失效；`set_error_handler` 被禁用或错误被抑制（`@`）时不触发。

## 检测与防御

- 检测：PHP 进程在 concat/类型转换附近崩溃，错误回调中出现对参与运算数组的重新赋值；堆上出现长度异常、gc_info 异常的巨大字符串或伪造的 `zend_closure`/`zend_module_entry` 访问；WebShell 流量中出现 `set_error_handler`、`str_repeat`、`pack("Q*")`、`zif_system` 等特征。
- 防御：升级 PHP 到不再受该 bug 影响的版本；不要依赖 `disable_functions` 作为安全边界——配合 `open_basedir`、禁用危险扩展、OS 层容器/seccomp/AppArmor 与最小权限；禁止不可信代码执行（上传白名单、模板/包含防护）；对 WebShell 与内存破坏利用特征做检测。
- 响应：发现可疑 PHP 进程内存布局或异常命令执行后，隔离实例、保留内存镜像/日志并轮换凭据。
