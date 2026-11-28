---
id: ctf-pwn-luajit-jit-spray-array-index-immediate-mcode-offset
title: LuaJIT JIT Spray：Array 索引成为 8 字节立即数，cargo 偏移跳入指令中部执行 shellcode 链
type: scenario
domain: ctf
path: ctf/pwn
technique: luajit-jit-spray-mcode-offset
aliases:
- JIT Spray
- LuaJIT mcode offset
- cargo 偏移跳转
- Array 索引立即数
- 立即数 shellcode 链
- DEFCON smuggler's cove
- mcode 错位执行
tags:
- pwn
- jit-spray
- luajit
- shellcode
- misaligned-execution
- defcon
- ctf
- immediate-constant
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V817
  verified_at: '2026-11-15T14:26:57+08:00'
  notes: 已对照原文与8张截图核对：debug_jit/cargo 的 offset 平移条件、ActionScript mov/xor→错位 nop+cmp al 示例、直接赋值进 xmm(img01/02)、Array 索引生成 movabs 立即数(img03)、每块≤6字节+2字节短跳转链、20 浮点完整 execve(img04)、MAX_SIZE 433/13 块上限、源码与 RBX/RCX 同页且 ASLR 下偏移固定(img05/06)、最终 9 浮点 exp 与 cargo(b,0x6a)（img07 及原文代码）均一致；最终 exp PoC 与原文逐字符一致。CTF 题无受影响版本。dedup 除自比对均 new/related（minishell execve 卡不同链），dup-scan 无涉及 pair。未复跑
---

## 一句话结论

当目标暴露了「把 JIT mcode 指针按任意 offset 重定位」的能力（如包装 LuaJIT 的 `cargo(func, offset)`），攻击者可以让 CPU 从 JIT 生成指令的**中部**开始解码，把指令里的操作数当作新指令执行（JIT Spray）；关键是把可控的 8 字节值塞进 JIT 代码作为立即数（LuaJIT 中 Array 的索引值会以 `movabs` 立即数形式出现），每个立即数放置 ≤6 字节汇编 + 2 字节短跳转，串成 shellcode 链，再从第一个立即数的偏移处进入。

## 原理

- JIT Spray 本质是「代码与数据的错位」：JIT 编译器把常量编码在指令流里，正常执行时它们是操作数；若从字节中间开始执行，就会按攻击者布局重新解码成指令。论文示例中 ActionScript 的 `mov eax, 0x3c909090` / `xor eax, 0x3c909090` 序列，从 +1 偏移开始变为 `nop nop nop; cmp al, 0x35; ...`。
- 本题的入口：`debug_jit` 暴露为全局 `cargo(func, offset)`，当 `offset != 0 && offset < szmcode-1` 时执行 `t->mcode += offset; t->szmcode -= offset;`，即把函数 JIT 代码的入口平移到任意字节偏移。
- 可控立即数的构造：直接写 `a[0]=0x1234` 时，数值被放进 xmm 寄存器（`movsd [rbp+...], xmm`），是 IEEE-754 双精度常量，而不是整数立即数。继续枚举语法后发现 **Array 的索引值**会生成 8 字节立即数：`a[0x1111111111111]=...` 编译为 `movabs rdi, 0x42f1111111111110`（即该索引的 double 位模式），这正是可控的 8 字节机器码载体。
- shellcode 链：每个 8 字节立即数容纳最多 6 字节真实指令，剩余 2 字节放短跳转 `\xeb <下一块偏移-2>` 跳到下一个立即数继续执行；不足 6 字节用 `nop` 填充。20 个浮点数即可构造完整 `execve("./dig_up_the_loot", {...}, NULL)`。
- 长度限制绕过：exp 被限制 433 字节（`#define MAX_SIZE 433`），最多只能塞 13 个浮点字面量；而把命令字符串以源码字符串形式写在 exp 里，gdb 可见源码、RBX、RCX 位于同一页且相对偏移在 ASLR 下固定，shellcode 直接用这些寄存器定位字符串，最终只需 9 个浮点数。
- 边界：入口 offset 必须小于 `szmcode-1` 且非 0；跳转位置若不是预期指令边界会崩溃，需要精确计算偏移；不同 LuaJIT 版本对常量放置方式不同，需先调试确认哪种语法产生立即数。

## 触发条件

- 程序把 JIT 代码入口/偏移暴露给攻击者（自定义 `cargo`、调试接口、偏移参数）。
- JIT 代码中可由攻击者控制常量（本例为 Lua 数组索引），且 JIT 不做常量盲化/随机化。
- 攻击者能提交一段被 JIT 编译的脚本并控制入口偏移；目标架构 x86-64。
- 有长度限制时，需要找到把数据（命令字符串等）放在 JIT 可寻址内存（源码/寄存器）中的办法。

## 利用步骤

1. 确认 `cargo(func, offset)` 行为：offset 非 0 且小于 mcode 大小时平移入口；`cargo(f,0)` 为正常入口。
2. 用 gdb 观察赋值语法生成的 JIT 指令，确认哪种写法产生可控的 8 字节立即数（本题为 Array 索引值；直接赋值进 xmm 的是 double 常量）。
3. 用脚本把 shellcode 按每 6 字节切块，尾部补短跳转，转换成 8 字节整数/浮点字面量，生成 exp 代码（约 20 块可完整执行 execve）。
4. 计算第一块中 shellcode 起始字节的偏移，`cargo(b, 0x6a)` 之类跳入；调试确认 RIP 落在预期位置。
5. 若 exp 有长度限制：把命令字符串直接写入源码，用运行时 RBX/RCX 指针引用（源码与寄存器同页、ASLR 下相对偏移固定），把 shellcode 压缩到 9 块。
6. 触发 JIT 并调用 `cargo` 后再次调用函数，执行链拿到 shell/读取 flag。

## PoC

```lua
-- 最终 exp（9 个浮点字面量；命令字符串写在源码中由 shellcode 通过寄存器引用）
a = {}
c = "./dig_up_the_loot\x00x\x00marks\x00the\x00spot"
function b(s)
a[6.296558090174646e-155]=0;
a[2.41846297676398e-222]=0;
a[1.8879529989201158e-193]=0;
a[1.8879518185292636e-193]=0;
a[1.8879517130205247e-193]=0;
a[1.8879517211856508e-193]=0;
a[1.8879517048553986e-193]=0;
a[1.8879517701764074e-193]=0;
a[2.6348604765033886e-284]=0;
end
b(c);
b(c);
cargo(b, 0x6a);
b(c);
```

```text
# 每块 8 字节布局示例（压缩后 9 块，节选）
0: 48 89 df      mov rdi, rbx
3: 48 89 f9      mov rcx, rdi
6: eb 11         jmp next
...
0: 6a 3b         push 0x3b
2: 58            pop rax
3: 0f 05         syscall
```

说明：本题为 DEFCON Qualifier 2022 smuggler's cove，基于 LuaJIT 包装并提供 `cargo` 偏移重置与 433 字节 exp 限制；截图验证了 xmm 常量、Array 索引立即数、源码与寄存器同页、9 块压缩 shellcode。未在本机复跑。

## 变体与关联

- 错位执行 JIT 代码的其他形态：V8 Wasm LazyCompile 篡改 jump_table_start 后跳入错位 shellcode，见 [[binary-pwn-browser-v8-wasm-lazycompile-jump-table-start-control-flow-hijack]]。
- JIT 常量盲化/随机化是防御此类手法的关键；本题的偏移重置等价于人为提供「任意入口」。
- 同类 JS 引擎挑战的堆利用见 [[ctf-pwn-boa-timedcache-valueof-gc-uaf-arraybuffer-fake-header]]。
- 边界：无偏移重置能力、JIT 常量不可控、或入口校验指令边界时失效。

## 检测与防御

- 不要向不可信输入暴露 JIT 代码入口/偏移（调试接口、自定义 `cargo` 等）；若必须提供，校验 offset 落在合法指令边界并限制范围。
- JIT 层可做常量盲化（constant blinding）、代码随机化与 W^X，使错位解码不可预测。
- 检测：进程内出现异常 mcode 偏移调用、崩溃地址落在 JIT 代码区中部、JIT 代码中出现短跳转密集的常量序列。
