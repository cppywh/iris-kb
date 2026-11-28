---
id: ctf-crypto-lfsr-known-mask-output-state-backsubstitution
title: LFSR 已知反馈 mask 与输出比特反推初始状态：按抽头位回代求解 32 位 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: lfsr-known-mask-output-initial-state
aliases:
- LFSR 初始状态恢复
- LFSR 已知 mask 求 flag
- 反馈函数回代
- lastbit 反推
- 线性反馈移位寄存器入门
tags:
- ctf
- crypto
- lfsr
- stream-cipher
- state-recovery
- gf2
- mask
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V703
  verified_at: '2026-11-13T20:32:48+08:00'
  notes: 已对照原文及图01-07核对：mask 抽头位 3/5/8/12/20/27/30/32（低位起）与原文一致；卡片 PoC 已独立复跑，解得初态 0x926201d7=flag{926201d7}，且用该初态重跑 lfsr 生成的 32 位 lastbit 与原文 key1 完全一致；原文为 CTF 题无版本信息；dedup 与既有 4 张 LFSR 卡（已知明文/未知 mask/B-M/GF3）均 related 非同链；无 sources/source_url 字段，符合规范
---

## 一句话结论

LFSR 的反馈是新状态最低位，等于当前状态与 mask 按位与后所有位的异或（即若干抽头位的奇偶校验）；当题目给出完整 32 位 mask 和连续 32 位输出（lastbit 序列）时，每个输出位都是一条关于初始状态 32 个比特的 GF(2) 线性方程，按抽头位置逐位回代或做一次 GF(2) 高斯消元，即可唯一恢复初始状态（即 flag）。

## 原理

- LFSR 状态更新（本题实现）：`output = (R << 1) & 0xffffffff` 左移并清掉最高位；`lastbit = XOR(R & mask)` 是抽头位异或；`output ^= lastbit` 把反馈位填到最低位。等价于 `R' = ((R << 1) | parity(R & mask)) & 0xffffffff`。
- `lastbit` 只会是 0/1，且关于 `R` 的各位是线性的（GF(2) 上的异或）。给定 `mask` 后，抽头位置固定；第 t 步的 `lastbit_t` 是第 t 步状态各位的线性组合，而第 t 步状态又完全由初始状态经过 t 次线性变换得到。因此 `lastbit_t = f_t(初始状态)` 全是线性方程。
- 本题 mask `0b10100100000010000000100010010100` 的抽头位（从低位起 1-indexed）为 3、5、8、12、20、27、30、32，所以每一步反馈 `lastbit = R3 ⊕ R5 ⊕ R8 ⊕ R12 ⊕ R20 ⊕ R27 ⊕ R30 ⊕ R32`。
- 反推技巧：当原始状态的最高位即将移出时，当前 32 位寄存器中其余 31 位要么是后续输出位（已知 lastbit），要么是刚恢复出的初始位；反馈方程中只剩一个未知位，解出 `R32 = lastbit ⊕ R3 ⊕ R5 ⊕ R8 ⊕ R12 ⊕ R20 ⊕ R27 ⊕ R30`，然后窗口右移一位继续解下一位，32 步即可得到完整初始状态。等价地，收集 32 个输出方程做 GF(2) 高斯消元也能得到同一解。
- 32 级 LFSR 的最大周期为 2^32-1，但题目以“32 位为一段、每 8 位打包成 1 字节、重复 100 段”的方式输出；恢复初始状态只需要其中 32 位连续的 lastbit（刚好足够解 32 个未知数），因此取开头 32 位即可。

## 触发条件

- 题目给出 LFSR 的完整反馈 mask（或抽头位置）与连续输出比特流，要求反推初始状态；初始状态长度 n 与 mask 位数一致，输出至少 n 位且无噪声。
- 输出位就是每次移位填入的反馈位（或可直接映射到反馈位）；状态更新是标准左移+反馈。
- 已知明文/密钥流与 flag 的关系（如 flag 的十六进制内容就是初始状态的 32 位）。

## 利用步骤

1. 从源码中提取状态位宽 n、mask 每个为 1 的位（抽头），确认反馈是抽头位异或、新位填入最低位。
2. 取开头 n 位连续输出作为 lastbit 序列 `key1`（注意输出打包顺序：每 8 位左移拼接成一个字节）。
3. 逐位回代：构造 `output = '?' + key1[:31]` 的窗口，按 `R32 = lastbit ⊕ R3 ⊕ R5 ⊕ ...` 解出当前位，并把该位补到 key1 左侧继续下一步。
4. 32 步后得到初始状态的比特序列（注意大小端），转十六进制并按题目格式拼出 flag（如 `flag{hex}`）。
5. 用恢复的初始状态重跑 LFSR，验证生成的输出序列与题目给出的 key 完全一致。

## PoC

```python
mask = 0b10100100000010000000100010010100
# 32 位 lastbit 序列（由题目 key 每 8 位一组转换；示例为某题已知值）
key1 = "00100000111111011110111011111000"
key2 = key1
flag = []

for i in range(32):
    output = '?' + key1[:31]
    # 反馈：lastbit = R3^R5^R8^R12^R20^R27^R30^R32
    # 反解即将移出的最高位 R32 = lastbit ^ 其余抽头位
    flag.append(str(int(key2[-1 - i])
                    ^ int(output[-3]) ^ int(output[-5]) ^ int(output[-8])
                    ^ int(output[-12]) ^ int(output[-20]) ^ int(output[-27])
                    ^ int(output[-30])))
    key1 = str(flag[i]) + key1[:31]

print("flag{" + hex(int(''.join(flag[::-1]), 2)).replace('0x', '') + "}")
```

```text
# 等价解法（GF(2) 高斯消元）：
# 对每个输出时刻 t，把 lastbit_t 写成初始状态 32 位的线性组合（异或），
# 32 个方程组成 A·s = b，解出 s 即为初始状态。
```

## 变体与关联

- 变体：mask 未知但初始状态/输出已知时，未知量变成 mask 的 n 位，同样建立 GF(2) 方程组（见关联卡）。
- 变体：输出不是 lastbit 而是状态的某一位/多位，或每步输出多比特，只需调整方程中取用的状态位。
- 变体：反馈非线性（NFSR/滤波函数）时线性方程不再成立，需用 SAT/Z3 或相关攻击。
- 关联：[[ctf-crypto-lfsr-known-plaintext-state-recovery]]（已知明文→密钥流比特→GF(2) 解初始状态）、[[ctf-crypto-lfsr-mask-recovery-output-state]]（已知状态与输出反推 mask 的对偶问题）、[[ctf-crypto-lfsr-bm-missing-bits-mask-recovery]]（B-M 算法与缺位爆破）、[[crypto-prng-filtered-lfsr-wg-anf-z3-state-recovery]]（非线性滤波 LFSR 的 Z3 建模）。
- 边界：输出有误码/缺位、mask 位宽与状态不一致、或状态更新方向/填充位理解错误时，回代结果无法复现后续输出；必须用完整序列验证。

## 检测与防御

- 检测（出题/评估视角）：LFSR 用作流密码密钥流且初始状态直接作为 flag/密钥、mask 公开或可推断、输出比特数不少于状态位数，即等价于把初始状态泄露给线性代数。
- 防御（设计视角）：不要用裸 LFSR 直接做密钥流；至少使用非线性滤波/组合生成器、秘密且足够长的初始状态与抽头，并限制输出长度；避免把明文/flag 直接编码为初始状态。
