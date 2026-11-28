---
id: ctf-reverse-swpuctf-easyre-rcl-carry-trailing-zero-vtable-solve
title: CTF 逆向：rcl/jb 循环还原字节「左移进位次数+尾零个数」特征，vftable 虚调用定位分组校验后分类爆破
type: scenario
domain: ctf
path: ctf/reverse
technique: ctf-reverse-rcl-carry-trailing-zero-solve
aliases:
- SWPUCTF2019 easyRE
- swpuctf{we18-l8co-m1e4-58to-swpu}
- rcl 进位次数 尾零个数
- vftable 虚调用定位校验函数
- 逐字符独立变换分组爆破
tags:
- ctf
- reverse
- windows
- x64dbg
- ida
- vtable
- rcl
- bit-operation
- brute-force
- anti-debug
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V852
  verified_at: '2026-11-16T08:11:01+08:00'
  notes: 已对照原文与26张图核对：虚表偏移0x1C/0x24、rcl/rcr+jb语义、res1/res2/res3公式、20字节常量小端拼接与PoC脚本均与原文一致；flag swpuctf{we18-l8co-m1e4-58to-swpu}与图25/26一致；未执行exp
---

## 一句话结论

SWPUCTF2019 easyRE 用 C++ 虚表绑定校验函数、并对 flag 的每个字符做「左移到进位的次数 + 右移尾零个数」的位特征变换，再把 4 个字符的三个中间值移位或运算成一个 DWORD 与常量比较；由于每个字符的变换互相独立，先按变换结果对 `A-Za-z0-9` 分类建表，再对每组 4 个字符枚举，即可脚本化还原出 `swpuctf{we18-l8co-m1e4-58to-swpu}`。

## 原理

- **启动期反调试**：`main` 首先调用 `sub_40EF90`，动态取 `Ntdll.dll` 的 `NtQueryInformationProcess`，以 `ProcessDebugPort(7)` 查询当前进程，返回非 0 即判定被调试并退出。绕过见「利用步骤」第 1 步（本卡不展开，已有专门卡覆盖）。
- **C++ 虚表分发混淆**：`main` 构造对象并写入 `EASYRE::vftable`，校验入口 `sub_4024B0` 通过 `(*(this+0xC))(this)`、`(*(this+0x18))(this)`、`(*(this+0x28))(this)` 间接调用；按虚表偏移 `0x1C -> sub_402730`、`0x24 -> sub_4028A0` 解析后，才能看到真正的格式校验（`sub_402500`）与变换逻辑。直接交叉引用看不到对变换函数的 call。
- **格式校验**：`sub_402500` 把 `"Ncg`esdvLkLgk$mL=Lgk$mL=Lgk$mL=Lgk$mL=Lgk$mLm"` 逐字节异或 `0x10`，得到正则 `^swpuctf\{\w{4}-\w{4}-\w{4}-\w{4}-\w{4}\}`，即 flag 为 5 组 4 位 `\w`，用 `-` 分隔。按此格式输入（如 `swpuctf{1234-5678-9012-3456-7890}`）即可越过格式分支进入变换。
- **逐字符位特征（sub_402730）**：取每一组 4 个字符，对每个字节计算两个由编译器循环产生的量：`rcl dl,1` 后由 `CF` 控制的 `jb` 循环计数得到「左移到移出第 8 位的次数」（即 `8 - 最高有效位位置`），`shr/rcr` 后同样由 `CF` 控制的循环计数得到「右侧连续 0 的个数（尾零）」。由二者再算三个中间值（与原文 exp 一致，IDA 反编译少写了一步移位）：
  - `res1 = 左移进位次数 + 尾零个数`
  - `res2 = ((c << 左移进位次数) & 0xff) >> res1`
  - `res3 = ((c >> (8 - 左移进位次数)) << 左移进位次数) | (((c << (8 - 尾零个数)) & 0xff) >> res1)`
- **分组组合（sub_4028A0）**：5 组循环，每组把 4 个字符的 8 个片段用 `<< v14`（`v14` 从 `0x20` 开始递减）后 OR 成两个 DWORD：前 4 个片段来自 `res2`（受组内其它字符移位影响），后 4 个片段来自 `res3`（每个字符独立）；同时生成 4 个字节 `尾零个数 | (16 * 左移进位次数)`。
- **最终比较（sub_402A00）**：把计算出的 40 字节（每组一个 DWORD）与对象初始化数据比较——前 20 字节为硬编码常量 `08 EA 58 DE 94 D0 3B BE 88 D4 32 B6 14 82 B7 AF 14 54 7F CF`，后 20 字节为字符串 `"  03\"3   0 203\"   $ "`。正因为第二个值只与单字符的两个位特征有关，可以先把字符集按它分类，缩小每组 4 个字符的枚举空间。

## 触发条件

- 目标为 Windows 32 位 MSVC 程序（C++ 对象 + 虚表），启动期 `NtQueryInformationProcess(ProcessDebugPort)` 反调试。
- 输入的 flag 通过正则格式校验后，才进入按 4 字符分组的位变换与常量比较。
- 分析者可使用 IDA 静态还原虚表与分支、用 x64dbg 动态确认位运算语义，并能编写脚本枚举求解。

## 利用步骤

1. **绕过反调试**：两种方式任选——(a) 动态单步到 `call sub_40EF90` 之后的判断，把条件跳转后的 `jmp` 退出分支 NOP 掉；(b) 先在调试器外直接运行程序，等它走到 `Please input your flag`，再用 x64dbg `附加`（Alt+A）到已运行进程，启动期检测已执行完，不会重跑。详细机制见关联卡。
2. **定位校验链**：`strings`/交叉引用找 `Please input your flag`、`Congratulations`，沿 `main -> sub_40F150 -> sub_4024B0` 到达虚调用；按虚表内存（`EASYRE::vftable` 偏移 `0x1C`、`0x24`）解析出 `sub_402730`（位特征）与 `sub_4028A0`（分组组合）。
3. **还原格式正则**：对 `"Ncg`esdv..."` 逐字节 XOR `0x10` 得到 `^swpuctf\{\w{4}-\w{4}-\w{4}-\w{4}-\w{4}\}`，构造假 flag 越过格式分支，动态验证后续变换。
4. **确认位运算语义**：在 `rcl dl,1` / `jb`、`rcr al,1` / `jb` 处下断，观察 `CF` 触发时的移位次数与寄存器值，确认「左移进位次数」和「尾零个数」两个量的计算（反编译伪代码与汇编有出入，以汇编/动态值为准）。
5. **分类 + 分组枚举**：按 `尾零个数 | 16 * 左移进位次数` 对字符集分类，与第二组 20 字节常量逐位匹配；再对每组 4 个候选字符枚举，按 `v14` 递减规则拼出 DWORD，与第一组常量（小端）比较，命中即得该组 4 字符。
6. 拼接 5 组得到 flag，提交验证。

## PoC

原文 exp 核心（Python；`s` 为 20 字节第一组常量、`s2` 为 20 字节第二组字符串，按 4 字符一组求解）：

```python
import string

def check_1(c):  # 左移到移出第 8 位的次数
    n = 0
    while True:
        c <<= 1; n += 1
        if c & 0x100: return n

def check_0(c):  # 右侧连续 0 的个数
    n = 0
    while True:
        if c & 1: return n
        n += 1; c >>= 1

def generate_0(c):
    r1 = check_0(c) + check_1(c)
    r2 = ((c << check_1(c)) & 0xff) >> r1
    r3 = ((c >> (8 - check_1(c))) << check_1(c)) | (((c << (8 - check_0(c))) & 0xff) >> r1)
    return [r1, r2, r3]

s  = ['08','EA','58','DE','94','D0','3B','BE','88','D4','32','B6','14','82','B7','AF','14','54','7F','CF']
s2 = '  03"3   0 203"   $ '
d = {}
for key in set(s2):
    d[key] = [ch for ch in string.ascii_letters + string.digits
              if (check_0(ord(ch)) | (16 * check_1(ord(ch)))) == ord(key)]

flag = 'swpuctf{'
for g in range(5):
    first = int(s[4*g+3] + s[4*g+2] + s[4*g+1] + s[4*g], 16)  # 小端 DWORD
    cand = [d[x] for x in s2[4*g:4*g+4]]
    for a in cand[0]:
        for b in cand[1]:
            for c in cand[2]:
                for e in cand[3]:
                    v14, tmp = 0x20, 0
                    for ch in (a, b, c, e):
                        v14 -= 8 - generate_0(ord(ch))[0]
                        tmp |= generate_0(ord(ch))[1] << v14
                    for ch in (a, b, c, e):
                        v14 -= generate_0(ord(ch))[0]
                        tmp |= generate_0(ord(ch))[2] << v14
                    if tmp == first:
                        flag += a + b + c + e + ('' if g == 4 else '-')
print(flag)
```

输出（原文提交 BUUCTF 验证通过）：

```text
swpuctf{we18-l8co-m1e4-58to-swpu}
```

## 变体与关联

- [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]：`NtQueryInformationProcess(ProcessDebugPort)` 等反调试 API 的识别与参数/返回值篡改绕过。
- [[code-analysis-reverse-anti-debug-attach-process-startup-bypass]]：先裸跑再附加进程、跳过启动期反调试的通用手法（本例方式 b）。
- [[ctf-reverse-cpp-vtable-modified-tea-mask-xor]]：同为 C++ 虚表隐藏校验函数的 CTF 题，但变换为魔改 TEA+掩码异或；本卡是位特征分类爆破。
- 变体：编译器把「求最高有效位/尾零」写成 `rcl`+`jb`、`shr/rcr`+`jb` 循环时，IDA 伪代码常把循环语义还原得不完整，应直接按汇编的 `CF` 语义（进位/移出位）理解；逐字符独立的变换都可用「分类映射 + 枚举」替代逐位求解。
- 边界：本例是 32 位 PE、字符集限定 `A-Za-z0-9`；flag 字符集更大或分组间有依赖时需要换约束求解（z3 等）。

## 检测与防御

- 识别特征：`NtQueryInformationProcess`+`ProcessDebugPort` 启动检测；C++ 虚表槽位间接调用（`call [reg+off]`）隐藏校验函数；`rcl`/`rcr`+`jb` 的进位控制循环；40 字节常量与字符串并列在对象初始化中等待比较。
- 防御/加固（出题视角）：位变换本身不构成安全边界，若要求抵抗爆破，应增加字符间依赖（整体扩散/多轮混合）或加大分组长度；校验函数避免只依赖单一常量表。
- 分析防御（做题视角）：反调试用「附加进程」或 patch 分支绕过；反编译与汇编不一致时以动态执行值为准；逐字符独立变换优先建表分类，能指数级降低枚举量。
