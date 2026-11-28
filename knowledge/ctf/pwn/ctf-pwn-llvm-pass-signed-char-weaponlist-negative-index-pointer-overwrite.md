---
id: ctf-pwn-llvm-pass-signed-char-weaponlist-negative-index-pointer-overwrite
title: LLVM Pass PWN：weaponlist 的有符号 char 下标回绕成负索引，改写相邻 score/cmd 全局指针，过 score 检查后 backdoor 执行 system(sh)
type: scenario
domain: ctf
path: ctf/pwn
technique: llvm-pass-signed-char-index-wrap-adjacent-global-pointer
aliases:
- 强网杯 2022 yakagame
- LLVM PASS PWN 三
- weaponlist 负索引
- char 下标回绕
- opt -load yaka.so
- score 指针 GOT 绕过
- cmd 指针改 sh
tags:
- pwn
- llvm
- pass
- global-buffer-overflow
- signed-char
- index-wrap
- pointer-overwrite
- ctf
- qwb
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V802
  verified_at: '2026-11-15T06:15:20+08:00'
  notes: 已对照原文全文与14张本地截图核对：图01 vtable sub_C880、图02 gamestart 处理、图04 getNumOperands=参数+1、图05 fight/backdoor 条件 *score>0x12345678、图06 merge/destroy、图07 upgrade、图08 cmd 解码函数、图12 char v33 signed 下标 weaponlist[v33] 越界写、图13 .bss cmd@0x2169A8 score@0x2169B0 weaponlist@0x2169C0、图14 backdoor system@plt 参数为 "sh"，与卡片一致；exp 字节 0x6ea4bd/0x77def0、索引 -0x18=-24=232、-0x10=-16=240 均按原文复现。dedup 除自身外均 new，dup-scan 无 pair。未验证点：原文无已开 PIE 说明与完整 binary，0x6ea4bd 与图14 system 参数 0x412229 之间是否经二次解引用/指针槽无法仅凭截图确认，按原文 exp 保留
---

## 一句话结论

在 LLVM Pass PWN 题（强网杯 2022 yakagame）中，pass 用一个有符号 `char v33` 作为全局 `weaponlist` 的下标，遍历 `funMap` 时自增，到 127 后回绕为 -128；对未识别函数名的调用会让 pass 把缓存的参数值写入 `weaponlist[v33]`，负下标正好落到紧邻 BSS 的 `score` 与 `cmd` 两个全局指针上：先把 score 指针改成指向某个 GOT 项（其内容大于 `0x12345678`）绕过分数检查进入 backdoor，再把 cmd 指针改成指向二进制内的 `sh` 字符串，backdoor 里的 `system(cmd)` 即执行 shell。

## 原理

- **题目形态**：给定 `opt-8`、`yaka.so`、readme，服务以 `opt-8 -load ./yaka.so -ayaka ./exp.ll` 运行攻击者提交的 LLVM IR。恶意代码通过编写 `.ll` 里的函数名与调用触发 pass 逻辑，pass 自身即攻击面。
- **pass 逻辑**：`yaka.so` 的 `runOnFunction` 识别 `gamestart`、`fight`、`merge`、`destroy`、`upgrade`、`wuxiangdeyidao`、`zhanjinniuza`、`guobapenhuo`、`tiandongwanxiang` 等函数名并执行对应游戏逻辑；对未识别的函数名，把「函数名 → 参数值」存入 `std::map<std::string, unsigned char> funMap`。再次遇到已缓存的函数名时，pass 从 map 头开始遍历，`char v33 = 0; ++v33` 逐个对齐，命中时执行 `weaponlist[v33] = *(_BYTE *)(node + 32)`，即把该函数调用时缓存的参数值写入全局 `weaponlist`。
- **有符号下标回绕**：`v33` 是 `char`（x86 上默认有符号），0..127 之后 `++` 变成 -128，继续 -127…-1。`weaponlist` 声明为 `char weaponlist[256]`，合法下标只有 0..255；负下标越界写到数组前面的 BSS。
- **BSS 布局**：反编译/符号可见 `cmd`（char *，指向 `malloc(0x10)` 的命令缓冲区）在 `0x2169A8`，`score`（__int64 *，指向 `malloc(8)`）在 `0x2169B0`，`weaponlist` 在 `0x2169C0`。于是 `weaponlist[-0x18]` 对应 cmd 指针的 8 个字节、`weaponlist[-0x10]` 对应 score 指针的 8 个字节，负索引写入等价于改写这两个指针。
- **score 检查绕过**：`fight(index)` 比较 `weaponlist[index]` 与 boss，赢了才写 `*score = 差值`；但无论胜负，随后都有 `if ((__int64)*score > 0x12345678) backdoor();`。把 score 指针改成某个 GOT 项地址，使其解引用得到的 8 字节内容大于 `0x12345678`，即可不赢下战斗直接进入 backdoor。
- **命令指针改写**：backdoor 里对 `cmd` 缓冲区做异或/加减（wuxiangdeyidao/zhanjinniuza/guobapenhuo/tiandongwanxiang 可解码乱码命令），最终 `system(cmd)`。直接把 cmd 指针的低 3 字节改成二进制中 `"sh"` 字符串的地址，就无需解码原命令，`system("sh")` 直接起 shell。opt-8 未开 PIE，地址固定，可用 `ROPgadget --binary opt-8 | grep sh` 找到字符串地址。
- **为什么需要 256 个函数**：`funMap` 是 `std::map`，按函数名字典序排列；只有新函数名才会追加到 map 尾部并让下标递增（重复调用同名函数仍写同一位置）。生成 `z1r0000`…`z1r0255` 这样字典序递增的 256 个名字，按顺序调用即可让 `v33` 从 0 走到 127 再走到 -128..-1，覆盖全部正负下标。

## 触发条件

- 服务把攻击者可控的 LLVM IR 交给 `opt -load <恶意或含漏洞的 pass>` 执行（CTF 里的 LLVM PASS PWN 题型）。
- pass 内用有符号 `char`/`short` 计数或下标访问全局数组，且无边界检查；数组旁边紧邻敏感全局（指针、命令缓冲区、分数等）。
- 目标二进制未开 PIE（或可泄露基址），使 GOT 项与字符串地址可预测；存在依赖全局状态的可达危险路径（本例 backdoor → `system(cmd)`）。
- 攻击者能控制足够多的不同函数名，使下标跨越回绕点。

## 利用步骤

1. 逆向 pass 的 `runOnFunction`（vtable 最后一项），确认识别函数名表与「未识别函数名 → funMap → weaponlist[char 下标]」的写入逻辑。
2. 按字典序生成 256 个不同函数名（如 `z1r0000` 至 `z1r0255`），在 `gamestart` 中按相同顺序调用；每个调用参数即要写入的字节值。
3. 第一轮全部传 0：清零 weaponlist 及前方 cmd/score 指针，避免残留值干扰。
4. 计算负下标：`i >= 128` 时实际下标为 `i - 256`；`-0x18 = 232`、`-0x10 = 240`。
5. 用 `z1r0232`…`z1r0234` 写入 cmd 指针低 3 字节为 `"sh"` 字符串地址；用 `z1r0240`…`z1r0242` 写入 score 指针为某 GOT 项地址。
6. 调用 `fight(0)` 触发 score 检查（GOT 内容 > `0x12345678`），进入 backdoor，`system(cmd)` 执行 `sh`。

## PoC

```c
/* 用脚本批量生成 256 个函数与调用，节选关键部分 */
void z1r0232(int a){}
void z1r0233(int a){}
void z1r0234(int a){}
void z1r0240(int a){}
void z1r0241(int a){}
void z1r0242(int a){}

void gamestart(){
    /* 第一轮：全部传 0，清零 weaponlist 与相邻指针 */
    /* z1r0000(0); ... z1r0255(0); */
    /* -0x18：cmd 指针低 3 字节 -> 二进制内 "sh" 地址 */
    z1r0232(0xbd);
    z1r0233(0xa4);
    z1r0234(0x6e);
    /* -0x10：score 指针低字节 -> 大值 GOT 项地址 */
    z1r0240(0xf0);
    z1r0241(0xde);
    z1r0242(0x77);
    fight(0);
}
```

说明：上述指针字节来自原文目标 `opt-8` 的具体地址（示例 `0x6ea4bd` 附近与 `0x77def0` GOT 地址），实际需按目标二进制的 `"sh"` 字符串地址与 GOT 表项内容调整；完整 exp 还需生成 256 个函数名并按序调用。可从调试器确认最终 `backdoor` 中 `system(cmd)` 的 `cmd` 指向 `"sh"`。

## 变体与关联

- 同为「有符号 8 位偏移/下标反向越界写相邻全局」的字节码 VM 实例见 [[ctf-pwn-bytecode-vm-signed-offset-oob-write-global-command-system]]：那里直接写命令缓冲区内容，本卡写的是指针，且多了一步用 GOT 内容绕过分数检查。
- 编译器相关 pass 的数组/类型混淆类题可参考 [[ctf-pwn-compiler-regalloc-spill-live-interval-array-string-confusion]]。
- LLVM PASS PWN 通用套路：先找 `runOnFunction` 虚表入口，再构造 `.ll` 的函数名/参数驱动 pass 内部逻辑；同类题（如 CISCN satool）都会把游戏/校验逻辑放在 pass 的全局状态里。
- 原文也给出另一种思路：用 `wuxiangdeyidao`（异或 0x14）、`zhanjinniuza`（异或 0x7f）、`guobapenhuo`（减 9）、`tiandongwanxiang`（加 2）逐步解码 backdoor 中原有的乱码命令字符串；本卡选择直接改写 cmd 指针为 `"sh"`，更短。

## 检测与防御

- 防御（题目/服务设计）：任何用用户输入索引全局数组的地方都必须用无符号类型并做 `index < ARRAY_SIZE` 检查；不要把敏感指针/命令缓冲区与用户可控数组放在相邻 BSS。
- 防御：以 `-fPIE -pie` 编译并开启 ASLR，增加地址预测难度；对提交的 IR 做函数数量/名字长度限制，拒绝异常数量的未识别函数。
- 防御：生产环境不要对不可信输入运行 `opt -load` 第三方 pass；确实需要时在沙箱中运行并限制可调用的 pass 逻辑。
- 检测：LLVM IR 中出现大量按字典序命名、仅用于填充 map 的陌生函数；`weaponlist` 下标相关的符号/反编译检查。
- 检测：对 pass 内全局数组访问做静态审计（有符号下标、无边界检查、相邻敏感全局），以及运行时对 backdoor/system 调用链的监控。
