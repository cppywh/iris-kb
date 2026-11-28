---
id: code-analysis-dynamic-debugging-self-decrypting-shellcode-stub
title: 自解密 shellcode stub 逆向：lea 定位密钥与 payload、魔数取模循环就地 XOR、jmp 前 dump 并复刻生成
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: self-decrypting-shellcode-stub-xor-modulo
aliases:
- 自解密 Shellcode
- 自混淆 Shellcode
- shellcode 内嵌解密器
- lea r11 密钥
- 魔数取模 XOR 解密
- jmp r8 dump
- 自解密 shellcode 生成
tags:
- shellcode
- self-decrypt
- xor
- reverse-engineering
- unpacking
- x64dbg
- windows
- cobalt-strike
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V742
  verified_at: '2026-11-14T08:26:38+08:00'
  notes: 已对照原文与6张图逐张核对：图01 x64dbg 反汇编与卡内指令序列一致（lea r11,[rip+0x3D]、xor r9d,r9d、lea r8,[r11+0xD]、mov r10,r8、mov eax,AAAAAAAB、mul r9d、mov eax,r9d、inc r9d、shr edx,3、lea ecx,[rdx+rdx*2]、shl ecx,2、sub eax,ecx、mov al,[rax+r11+1]、xor [r10],al、inc r10、cmp r9d,2A0、jb、jmp r8、CC CC CC、C2）；图02 密钥区 0x44=C2、0x45-0x50 为 12 字节密钥；图03 标注 KEY 与 0x51 payload 起点；图04/05 Offsets 视图 S51 Start=0x51 Size=0x2A0（672）；图06 CS Team Server 收到 ReLay 主机 initial beacon（上线）。已修正两处：整体布局原写作『stub 0x00–0x44 + jmp r8 在密文后』不准确，改为 [0x00–0x40 stub（0x3E 处 jmp r8）][0x41–0x43 CC][0x44 C2][0x45–0x50 key][0x51 payload]；循环体说明补上 mov eax,r9d 与 inc r9d（否则 sub eax,ecx 的取模推导不成立）。原文未涉及产品版本；解密后 CS Stager 功能级逆向原文外链未展开，跳过合理。dedup top 候选为滚动 XOR/MZ 无内嵌 PE 等其他样本卡（related/new），非同一链。未验证点：未复跑样本与生成器；frontmatter 无 sources/source_url（来源 xz.aliyun.com/news/11815）。
---

## 一句话结论

自解密 shellcode 把“解密器 stub + 密钥 + XOR 密文 payload”打包成一段位置无关代码：入口用 `lea r11,[rip+off]` 指向密钥区、`lea r8,[r11+0xD]` 指向 payload、循环用魔数乘法求 `i%12` 取密钥字节就地 XOR，最后 `jmp r8` 执行解密后的 payload；逆向时识别这几个特征即可直接从 stub 求出密钥长度/偏移与 payload 大小，在 `jmp r8` 前 dump 或按同一算法离线还原，并能用模板生成同类自解密 shellcode。

## 原理

- **整体布局**（文章样本）：`[0x00–0x40 解密器 stub（0x3E 处为 jmp r8）][0x41–0x43 CC CC CC][0x44 C2][0x45–0x50 12 字节密钥][0x51 起 XOR 密文 payload]`。stub 全程用 RIP 相对 `lea` 定位自身数据，因此加载到任意地址都能运行。
- **关键指令序列**：
  - `lea r11,[rip+0x3D]` → r11 指向 0x44（密钥区前 1 字节，该字节为 `C2`，与前面的 `CC CC CC` 一起充当反调试/干扰）；
  - `xor r9d,r9d` 清零循环计数；`lea r8,[r11+0xD]` → payload 起点（0x44+0xD=0x51）；`mov r10,r8` 保存写指针；
  - 循环体：`mov eax,0xAAAAAAAB; mul r9d; mov eax,r9d; inc r9d; shr edx,3; lea ecx,[rdx+rdx*2]; shl ecx,2; sub eax,ecx` —— 用魔数乘法 + 移位求出 `floor(i/12)` 并乘回 12，`mov eax,r9d` 取回 i 后 `sub` 得到 `i%12`；
  - `mov al,[rax+r11+1]` 取 `key[i%12]`（+1 跳过 0x44 的 `C2`）；`xor [r10],al` 就地解密；`inc r10; inc r9d`；
  - `cmp r9d,<imm32>` 与 payload 总长比较，`jb` 循环；结束后 `jmp r8` 跳到已解密的 payload。
- **参数直接可从 stub 读出**：`lea r8,[r11+0xD]` 中的 0xD = 1（跳过 C2）+ 12（密钥长度），因此密钥长度 = 偏移-1；`cmp r9d,imm32` 的立即数就是 payload 长度（文章为 0x2A0 = 672）；密钥紧随 0x44 之后、密文紧随密钥之后。
- **为什么叫自解密**：解密逻辑与密文在同一段 shellcode 内，不依赖外部 loader 的 `VirtualAlloc`+`RtlCopyMemory` 流程；加载器只管把整段 shellcode 放进可执行内存并跳入，stub 自己完成解密并转交控制权。静态看到的只是 stub 与高熵密文。
- **复刻生成**：只要按相同布局拼出“固定 stub（占位 payload size）+ 随机 12 字节密钥 + 用该密钥 XOR 的 payload”，即可产出同类自解密 shellcode；文章用 CobaltStrike 原生 payload 作为被加密内容验证上线。

## 触发条件

- 拿到一段入口不是明文 payload、而是先做内存解密再 `jmp reg` 的 shellcode（常见于二开 C2、免杀加载器）。
- 可反汇编 stub（x64dbg/IDA/Ghidra）或能在简单 loader 中加载后动态调试。
- 样本未启用强反调试，或可绕过（本样本只有 `CC CC CC`/`C2` 干扰）。
- 需要提取解密后 payload 做后续分析（C2 配置、家族识别）。

## 利用步骤

1. 用简单 shellcode 加载器（`VirtualAlloc`+`memcpy`+`CreateThread`）加载样本，x64dbg 附加并定位 shellcode 基址。
2. 反汇编入口，识别 `lea r11`/`xor r9d`/`lea r8`/`mov r10` 与循环中的魔数乘法片段，确认这是取模 XOR 解密器。
3. 从 `lea r8,[r11+0xD]` 推出密钥长度（0xD-1=12）、payload 起点；从 `cmp r9d,imm32` 读出 payload 长度（0x2A0）。
4. 在内存窗口确认密钥区与密文起点（文章：0x44 为 C2，0x45–0x50 为 12 字节密钥，0x51 起为密文）。
5. 在 `jmp r8` 指令处下断点，运行到断点后 r8 即明文 payload 起点、长度取上一步大小，直接 dump。
6. 或离线按 `plain[i] = cipher[i] ^ key[i % 12]` 还原；dump 结果中出现 `KernD...el32.dll`、`Wini...net.`、`LoadLibraryA`、`InternetReadFile`、`InternetOpenUrlA`、`VirtualAlloc` 等字符串，可继续按 CS Stager 方法分析。
7. 需要变体时用模板生成：替换密钥、payload 与 size 立即数即可。

## PoC

解密逻辑等价伪代码：

```c
for (int i = 0; i < size; i++)
    payload[i] ^= key[i % 12];   // key 位于 stub 后第 1 字节起，size=0x2A0
// 之后 jmp payload
```

文章给出的生成器核心（Go，节选）：

```go
prefix := []byte{0x4C,0x8D,0x1D,0x3D,0x00,0x00,0x00,0x45,0x33,0xC9,0x4D,0x8D,0x43,0x0D,
    0x4D,0x8B,0xD0,0xB8,0xAB,0xAA,0xAA,0xAA,0x41,0xF7,0xE1,0x41,0x8B,0xC1,0x41,0xFF,0xC1,
    0xC1,0xEA,0x03,0x8D,0x0C,0x52,0xC1,0xE1,0x02,0x2B,0xC1,0x42,0x8A,0x44,0x18,0x01,0x41,
    0x30,0x02,0x49,0xFF,0xC2,0x41,0x81,0xF9}
suffix := []byte{0x72,0xD3,0x49,0xFF,0xE0,0xCC,0xCC,0xCC,0xC2}

key := GenRandomKey()                 // 12 字节
enc := XorEncrypt(payload, key)       // payload[i] ^ key[i%12]
sizeBuf := littleEndian32(len(payload))
shellcode := prefix + sizeBuf + suffix + key + enc
```

生成后用简单加载器运行，文章验证可正常上线（CS Beacon 回连）。

## 变体与关联

- 外部加载器在 `VirtualAlloc`/`RtlCopyMemory` 处 dump 的路线见 `code-analysis-dynamic-debugging-multi-layer-shellcode-decrypt-dump`；分片文件 + 16 字节块 XOR 的 loader 见 `code-analysis-dynamic-debugging-split-shellcode-file-loader-xor`。
- 自解密 stub 可替换加密算法（RC4/AES/滚动 XOR），但 `lea` 定位、取模/循环、`jmp reg` 的控制流特征类似；换密钥长度需同步修改 `lea` 偏移与取模常量（12）。
- 与 `code-analysis-reverse-windows-shellcode-rolling-xor-embedded-cs-pe` 等滚动 XOR 样本分析卡同属“shellcode 解密还原”，区别是本卡为“解密器内嵌在同一段 shellcode 内并自跳转”。
- 解密后 CS Stager 的分析可参考 CS Stager 逆向类卡片。

## 检测与防御

- 对自解密 stub 建立 YARA/内存特征：`lea r11,[rip+..]` + 魔数 `0xAAAAAAAB` 取模 + `xor [reg],al` 循环 + `jmp reg` 的组合，或固定 stub 字节前缀。
- 内存扫描：在可执行内存中查找解密后的 Beacon 特征（MZ/PE、`ReflectiveLoader`、配置结构），以及 `0x2A0` 类小尺寸 payload 的异常可执行内存。
- 动态沙箱在 `jmp reg`/`call reg` 前转储并分析目标内存；监控加载器 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 后直接跳转的行为。
- 防御侧更新检测规则以覆盖“内嵌解密器”形态，避免只匹配外层 loader 或明文特征。
