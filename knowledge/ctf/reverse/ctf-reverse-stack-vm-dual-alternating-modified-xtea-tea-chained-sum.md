---
id: ctf-reverse-stack-vm-dual-alternating-modified-xtea-tea-chained-sum
title: 栈式 VM 双套指令按轮交替执行魔改 XTEA/TEA：sum 跨组不重置与有符号除法陷阱还原
type: scenario
domain: ctf
path: ctf/reverse
technique: stack-vm-dual-alternating-modified-xtea-tea-decrypt
aliases:
- L3HCTF double-joy
- double-joy 题解
- 双套 VM 指令交替
- 魔改 XTEA + 魔改 TEA
- sum 不复位链式加密
- cdq 有符号除法 TEA
tags:
- ctf
- reverse
- vm
- bytecode
- xtea
- tea
- signed-division
- stack-vm
cve: []
severity: medium
confidence: high
status: draft
created: '2026-11-16'
updated: '2026-11-16'
---

## 一句话结论

程序把 40 字节输入当作 10 个 4 字节组，放进自定义栈式 VM 的两套字节码里按轮**交替**执行：每轮先做魔改 XTEA（`delta=123456789`、`base=987654321`，用 `(v<<4)^(v/32)` 形式），再做魔改 TEA（`delta=0x154cbf7`、`base=0x5eeddead`，用 `(v<<4)+key` 形式），最后与 10 个 dword 目标值逐组比较。还原时必须处理五个坑：双指令集交替、套头 XOR 两次相互抵消、sum 跨组链式不重置、`cdq` 后是有符号除法、除法不能用右移近似；按「从末组向前、全局 sum 用加密结束时的末值」逆向即可解出。

## 原理

- **VM 结构**：`main` 把输入 40 字节复制进 `vm_struct`（`ops`、`stack`、`op_index`、`stack_index`，sizeof 0x18）并调用 `vm`；`vm` 用跳转表按 opcode（0x0–0x12，共 19 个处理函数）分发，语义可用一个 Python 脚本解析：
  - 0x0–0x7：`inplace_add/sub/mul/div/mod/and/or/xor`；
  - 0x8：`stack[TOS1] = TOS`；0x9：`TOS = stack[TOS]`；
  - 0xA：`TOS = !TOS`；0xB：`TOS = (TOS < 0)`；0xC：交换栈顶两项；0xD：弹出；
  - 0xE：压入 4 字节立即数（小端）；0xF：`jmp`；0x10：条件跳转；0x11：`sub rsp, imm`；0x12：`return`。
- **双指令集交替**：程序内置两套字节码。每轮加密结束执行 `return` 回到 `main`，`main` 的循环再调用 VM 跑另一套指令——即两套加密在一轮结束后交换、轮流执行；只解析一套会漏掉一半变换。
- **套头 XOR 抵消**：两套指令开头都对每个字做了一次相同的 XOR（`0x1010101`、`0xa0a0a0a`）。除第一组紧接着做一轮加密外，后续每组连续经历两次相同 XOR（第二次直接抵消），最终只相当于一次 XOR——分析时容易把「两次 XOR」误算成额外变换。
- **魔改 XTEA 特征**：`v += (((v<<4) ^ (v/32)) + v) ^ (sum + key[sum & 3])`，一轮内两次（v0、v1 各一次），与标准 XTEA 的移位/异或/加法结构一致；修改点在 sum 初值（`base1`）、delta（`123456789`）与轮数。
- **魔改 TEA 特征**：`v0 += ((v1<<4)+key[4]) ^ (v1+sum2) ^ ((v1/32)+key[5])` 形式，同样一轮两次；delta2=0x154cbf7、base2=0x5eeddead。
- **sum 链式**：与标准 TEA/XTEA 每组重置 sum 不同，本题 sum 不重置，前一组的结果继续用于下一组（10 个 dword 即 5 个双字组，组间共享同一对 sum）。因此解密要从最后一组开始向前做，并把 sum 初始化为加密结束时的末值：原文解密脚本取全局 `sum1 = delta1*0x14*5 + base1`、`sum2 = delta2*0x14*5 + base2`——0x14 为轮数、5 为双字组数量，共累加 20×5=100 次。
- **有符号除法**：VM 的除法在汇编里用 `cdq` 以 EAX 符号位填充 EDX，是有符号除法。原文强调：标准 TEA/XTEA 用右移，这里用除法；在有符号数上右移与除法在最后一位舍入上存在差异，多轮会放大误差，所以复现必须用「除法」而不是「>>」。

## 触发条件

- CTF 逆向题：程序含自定义 VM（跳转表 + opcode 分发 + ops/stack 结构体），输入逐 4 字节与目标数组比较。
- 需要能从字节码或调试中还原 key、delta、base、轮数与两套指令集的执行顺序。

## 利用步骤

1. 定位 `main`：找输入拷贝进 VM 结构的代码（40 字节）、`vm` 调用点与最后的 10 个 dword 比较循环。
2. 写 opcode 长度解析器（0–0xD 单字节；0xE、0xF、0x10、0x11、0x12 带 4 字节小端立即数），把两套字节码反汇编成可读指令流。
3. 在 VM 中调试/静态确认 19 个 handler 的语义，按 `<<4`、`/32`、异或、相加的组合特征识别魔改 XTEA 与魔改 TEA，标出 key/sum/delta 的入栈位置。
4. 还原两套指令的交替关系与总执行次数（每轮 `return` 后换另一套）。
5. 用有符号 32 位整数实现 encrypt/decrypt；decrypt 从最高索引组向前处理，全局 sum 初始化为加密末值（原文为 `base + delta × 轮数 0x14 × 组数 5`）。
6. 解出的 10 个 dword 按内存小端拼回 40 字节输入，即为 flag。

## PoC

解密核心（原文 C 代码精简）：

```c
int32_t delta1 = 123456789,  base1 = 987654321;
int32_t delta2 = 0x154cbf7,  base2 = 0x5eeddead;
int32_t sum1 = delta1 * 0x14 * 5 + base1;   // 加密结束时的末值
int32_t sum2 = delta2 * 0x14 * 5 + base2;

void decipher(unsigned rounds, uint32_t v[2], int32_t key[8]) {
    int32_t v0 = v[0], v1 = v[1];
    for (unsigned i = 1; i < rounds; i++) {
        v1 -= ((v0 << 4) + key[6]) ^ (v0 + sum2) ^ ((v0 / 32) + key[7]);
        v0 -= ((v1 << 4) + key[4]) ^ (v1 + sum2) ^ ((v1 / 32) + key[5]);
        sum2 -= delta2;
        v1 -= (((v0 << 4) ^ (v0 / 32)) + v0) ^ (sum1 + key[(sum1 / 0x800) & 3]);
        sum1 -= delta1;
        v0 -= (((v1 << 4) ^ (v1 / 32)) + v1) ^ (sum1 + key[sum1 & 3]);
    }
    /* 首轮特殊处理：先做 TEA 逆运算，XOR 0x1010101/0x2020202，再做 XTEA 逆运算 */
    v[0] = v0; v[1] = v1;
}
```

目标数据与 key（原文）：

```text
target = {0xAEE0FAE8,0xFC3E4101,0x167CAD92,0x51EA6CBE,0x242A0100,
          0x01511A1B,0x514D6694,0x2F5FBFEB,0x46D36398,0x79EEE3F0}
key    = {0x0000494C,0x00006F76,0x00006520,0x00004355,
          0x00005354,0x00004F4D,0x00002074,0x00006561}
```

## 变体与关联

- 同类「自定义 VM + 魔改变种分组密码」：[[ctf-reverse-custom-vm-tea-like-30round-block-bruteforce]]（TEA-like + 分块爆破）、[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]（栈式 VM + 逐字符约束）、[[ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse]]、[[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]]（自定义 delta）。
- 本卡差异点：两套指令按轮交替、XOR 抵消、sum 跨组链式不重置、有符号除法与右移舍入差异——这些都是魔改 TEA/XTEA 题的高频坑，复现应以「指令实际语义」为准而非套用算法库。

## 检测与防御

- CTF 之外：自定义 VM + 修改 TEA/XTEA 不构成安全加密，不能用于真实数据保护。
- 逆向对策：可做字节码加密/指令混淆/反调试，但解释器语义最终仍可被动态调试还原；分析时优先写字节码反汇编器而不是逐条跟调试。
- 防御视角：真实软件若用此类 VM 做授权校验，应把关键常量（key/delta/sum）做完整性保护，并避免在比较处留下可直接提取的目标数组。
