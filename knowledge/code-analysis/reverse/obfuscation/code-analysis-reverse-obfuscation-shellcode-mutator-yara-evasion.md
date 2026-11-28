---
id: code-analysis-reverse-obfuscation-shellcode-mutator-yara-evasion
title: Shellcode 源码级突变器：在 NASM 汇编中随机插入语义等价无副作用指令，改变字节序列与哈希以绕过 YARA/内存签名扫描
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: shellcode-source-mutation-no-op-insertion-evasion
aliases:
- Shellcode Mutator
- shellcode 突变
- 无副作用指令插入
- 绕过内存扫描
- YARA 签名规避
- mutate.py no-instructions
- 汇编花指令插入
tags:
- reverse
- obfuscation
- evasion
- shellcode
- yara
- x86
- red-team
- nasm
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V787
  verified_at: '2026-11-14T22:45:43+08:00'
  notes: 12张图全部读取：图02/12 ShellcodeTesterx86.exe 加载315/319字节、RWX(0x40)内存新线程执行并弹窗；图03 sha256 a8fb8c2b...cb3、315字节、75.07%熵；图04 rizin 反汇编；图05 YARA 规则 $a 固定字节段+sha256兜底；图06 yara64 磁盘命中0x0、进程7316内存命中0x11900000/0x11be440、System32 无误报；图07 mutate.py 参数；图08 x64/x86_no_instruction_sets=[['nop'],['xchg eax, eax']]；图09 assembly_instructions 助记符表；图10 15%突变 Initial 53→Final 57 lines 并展示原样本仍命中；图11 突变体反汇编插入0x90；图12 突变体仍正常弹窗。本次修正：①原卡把 push/pop/mov/... 误写成『生成无副作用序列的指令模板』，更正为 assembly_instructions 是插入锚点助记符表、无副作用集为 nop/xchg eax,eax；②『ShellcodeTester 类加载器』更正为 ShellcodeTesterx86.exe 测试器（分配0x40 RWX并新线程执行）；③PoC 小标题补充『与插入锚点』。未验证点：图10 仅展示原样本命中，突变样本不命中为原文文字结论（该次 yara 命令未在截图中），未本机复跑。dedup 现跑除自匹配外均为 new（最高 cos 0.86），与 junk-instruction-equivalence-cancellation 为分析/构造两侧非同链；dup-scan 无 pair。无版本号未设 affected_versions。
---

## 一句话结论

在 shellcode 的 NASM 源码里按随机比例、随机位置插入「执行后寄存器与标志位保持不变」的指令（`nop`、`xchg eax,eax` 等 no-instruction 序列），每次重新编译都得到功能相同但字节序列、长度与文件哈希都不同的 shellcode；这样基于固定字节签名或哈希的 YARA 规则（磁盘与内存扫描）在样本变形后不再命中，而 shellcode 仍能正常执行——原文以 Didier Stevens 的 MessageBox shellcode 实测：15% 突变后 53→57 行、315→319 字节、插入 `0x90`、原 YARA 规则只命中原样本、新样本功能不变。

## 原理

- **检测依赖稳定特征**：blue team 对 shellcode 的检测常写成 YARA 规则：用一段固定字节序列（如 `E8 00 00 00 00 5B 8D B3 ?? ?? ?? ?? 56 ... E8`）匹配磁盘与内存，再加 sha256 精确哈希兜底。只要目标字节出现即判定命中，内存扫描则遍历进程内存区间（如 0x11900000、0x11be440）按同样规则匹配。
- **突变改变特征而不改变语义**：工具解析汇编源码，维护两份可扩展的「无副作用指令集」（x86 与 x64，原文实现均为 `['nop']`、`['xchg eax, eax']`），要求每条序列执行完后所有寄存器与 EFLAGS 与执行前一致；另维护 `assembly_instructions` 助记符表（`push`/`pop`/`ret`/`mov`/`xchg`/`xor`/`call`/`loop`/`test`/`jmp`/`jz`/`jnz`/`add`/`dec`/`shl`/`shr`/`cmp`/`loopnz`）用于识别源码中的指令行，按 `-m` 百分比在随机间隔处把无副作用指令（如 `0x90`）插入这些行附近。源码被改写后重新汇编，原固定字节区间被打断，字节偏移全部平移，长度与 sha256 随之变化。
- **与加密/编码壳正交**：加密壳无论多复杂，最终必须在内存中解密为可执行的原始形态，解密完成点仍可被内存扫描捕获；源码级突变不产生「解密瞬间」，执行形态本身就是从未出现在签名库里的新字节流。
- **概率博弈**：攻击者不知道防守方的规则内容，只能通过提高突变比例增加「打断任意未知签名」的概率；代价是 shellcode 体积增长（比例越高插入越多）和大于零的功能破坏风险（插入序列必须严格保持寄存器/标志等价，且不能改变跳转目标与相对偏移）。
- **功能验证方式**：原文用 `ShellcodeTesterx86.exe` 测试器分配 RWX（0x40）内存并新建线程执行突变后的 `.bin`；MessageBox 样本仍正常弹窗，证明突变保持了语义。

## 触发条件

- 红队/免杀场景：shellcode 将被注入执行，且目标环境有基于字节签名（YARA/EDR 内存扫描）的检测。
- 拥有或能编写 shellcode 的 NASM 汇编源码（工具作用于源码而非二进制）。
- 愿意接受体积增长，并通过测试器验证每次突变后的 shellcode 仍可执行。

## 利用步骤

1. 准备 shellcode 汇编模板（原文示例为 MessageBox shellcode 的 nasm 源码），先 `nasm` 编译并注入验证功能正常。
2. 用突变器生成变体：`python mutate.py -t sc.asm -s sc-mutated.asm -m 15`（15% 为插入比例；x86 模式加 `-x86`）。
3. 重新编译：`nasm -o sc-mutated.bin sc-mutated.asm`。
4. 用原 YARA 规则自测：`yara64.exe -w -s rule.yar sc-mutated.bin` 应不再命中；同时对比原样本仍命中，确认突变生效。
5. 注入测试器验证功能（原文弹窗仍出现）；失败则降低突变比例或检查等价指令序列。
6. 每次投放使用不同随机种子/比例重新生成，避免形成新的稳定特征。

## PoC

```text
# 突变器用法（ShellcodeMutator）
python mutate.py -t sc-mba-hello.asm -s sc-mba-hello-15.asm -m 15
# 输出：Initial length: 53 -> Final length: 57 lines

# 编译并自测
nasm -o sc-mba-hello-15.bin sc-mba-hello-15.asm
yara64.exe -w -s messagebox.yar sc-mba-hello-15.bin   # 不命中
yara64.exe -w -s messagebox.yar sc-mba-hello.bin      # 原样本仍命中

# 原检测规则示意（$a 为固定字节段 + sha256 兜底）
rule dstevens_messagebox {
    strings:
        $a = { e8 00 00 00 00 5b 8d b3 ?? ?? ?? ?? 56 8d b3 ?? ?? ?? ?? 56 6a 01 68 ?? ?? ?? ?? e8 }
    condition:
        hash.sha256(0, filesize) == "a8fb8c2b46ab00c0c5bc6aa8d9d6d5263a8c4d83ad465a9c50313da17c85fcb3" or any of them
}
```

无副作用指令集与插入锚点（示意）：

```python
x64_no_instruction_sets = [['nop'], ['xchg eax, eax']]
x86_no_instruction_sets = [['nop'], ['xchg eax, eax']]
assembly_instructions = ['push','pop','ret','mov','xchg','xor','call','loop','test',
                         'jmp','jz','jnz','add','dec','shl','shr','cmp','loopnz']
```

## 变体与关联

- 变体：替换而非插入（等价的 `xchg eax,eax` 换成 `nop`、`push/pop` 对）同样改变字节；也可多轮突变叠加。
- 关联：[[code-analysis-reverse-obfuscation-junk-instruction-equivalence-cancellation]]（同一知识面的分析侧：如何识别/折叠这类无副作用花指令）；[[code-analysis-reverse-obfuscation-x86-64-instruction-overlap-dual-stream]]（指令重叠构造）；[[code-analysis-reverse-obfuscation-llvm-pass-implementation]]（编译期插桩式混淆）；[[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]（shellcode 加载器侧混淆）。
- 边界：突变只对「未建模未知规则的固定字节签名」有效；基于行为（API 调用序列、RWX 区+执行流）、结构（熵、反汇编归一化后比对）与模拟执行的检测不依赖原始字节，突变无效或收益有限；插入序列破坏寄存器/标志等价时会导致 shellcode 崩溃。

## 检测与防御

- 检测侧：YARA 规则避免依赖单一段固定字节，组合多段特征、控制流结构与导入/字符串特征；内存扫描对命中先反汇编归一化（把 `nop`/等价序列折叠）再比对；优先行为检测（RWX 内存执行、shellcode 常见 API 序列、线程创建模式）。
- 规则维护：对同一样本按插入噪声做模糊匹配（wildcard 扩展、忽略短间隔字节），降低被简单突变绕过概率。
- 防御侧：EDR 覆盖内存扫描与行为链；对已知 shellcode 族做多特征聚类；红队视角下每次投放应重新生成并验证功能（本卡为规避技术资料，仅用于授权测试）。
