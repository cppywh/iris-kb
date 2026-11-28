---
id: code-analysis-reverse-unpacking-upack-runtime-decode-iat-repair-oep
title: UPack 运行时脱壳：跟头部解码循环、LoadLibraryA/GetProcAddress 循环重建 IAT，RETN 落地定位 OEP
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: upack-runtime-decode-iat-repair-oep
aliases:
- UPack 脱壳
- UPack 调试
- UPack OEP
- UPack 修复 IAT
- UPack 解码循环
- UPack RETN OEP
tags:
- reverse
- unpacking
- upack
- oep
- iat-repair
- ollydbg
- pe
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V800
  verified_at: '2026-11-15T04:33:56+08:00'
  notes: 已对照原文与30张图片核对；搬运 stub/解码循环/IAT 修复循环/RETN->0x100739D 与 OD 截图一致，修正了 mov esi 地址笔误（0x10270F0）、jl 与 push/pop ecx 指令；未实际跑样本复现，解码算法原文未展开
---

## 一句话结论

UPack 壳的入口（修正 RVA2RAW 后的真实 EP，示例文件偏移 0x18）不在原程序上，而是先经头内小段 stub 把文件尾部的数据搬到目标区并循环解码，随后用 `LoadLibraryA`+`GetProcAddress` 循环按头部残留的函数名字符串重建 IAT，最后用 `RETN` 弹出原程序入口；在 `RETN` 上设断或单步落地即 OEP（notepad 示例为 0x100739D）。

## 原理

- **执行骨架**：调试器载入后停在修正后的 EP（0x1018），指令为 `mov esi, <指向头部 RVA 0x11B0>; lods dword; push eax; push dword [esi+0x34]; jmp 0x10010A0`——典型的壳入口跳板，不是程序本体。
- **头部内搬运 stub**：0x10010A0 起 `push [esi+0x38]; lods; push eax; mov edi,[esi]; mov esi,0x10270F0; push 0x27; pop ecx; rep movs`，把第三节区（RVA 0x270F0，文件尾附近）的 0x27 字节复制到 `edi` 指向的文件尾（RVA 0x1FE28）；随后 `mov ebx,edi; stos dword [edi]; jmp 0x10010D8` 继续进入头部解码区（此处正是被 `SizeOfOptionalHeader=0x148` 扩出来的空隙，见关联卡）。解码代码就放在 PE 头的「无用空间」里，这也是头部被扭曲的原因之一。
- **解码循环**：0x101FD13 处 `pop eax; lea edx,[ebx+eax*4+0x58]; call [esi]` 反复调用解码函数（0x101FCCB 附近，函数体含 `shr eax,0xB; mul [edx]; mov edx,[ebx-4]; bswap edx; sub/cmp` 等运算，具体算法原文未展开），回调返回后 `jl 0x101FD68`（条件跳转）继续；0x101FE5B 附近 `mov cl,0x80; stos byte ptr [edi]; cmp edi,[esi+0x34]; jb 0x101FD13` 说明每轮把解码出的字节写往目标边界，直到填充完毕——即把压缩/加密的原程序数据还原到节 1。
- **IAT 修复循环**：0x101FE93 处 `call ecx`（OD 注释为 `KERNEL32.LoadLibraryA`）；接着 `xchg eax,ebx; lods byte; test al,al; jnz` 扫描以 0 结尾的 DLL 名字符串，`cmp [esi],al; jz; mov eax,esi; inc esi; xor eax,eax; lods word` 取函数序号，`push eax; push ebx; call ebp` 即 `GetProcAddress`，`stos dword [edi]` 把解析出的真实地址写进 IAT，`jmp 0x101FE96` 循环处理下一个名字。跟踪时能看到 `esi` 里的函数名字符串不断变化，可据此确认。
- **为什么必须运行时修复 IAT**：UPack 把正常导入表抹掉，只把函数名字符串散落在头部（`MZKERNEL32.DLL`、`LoadLibraryA`、`GetProcAddress` 等），并在导入目录里保留最小描述（见关联卡）；壳在运行时自己 `LoadLibrary`/`GetProcAddress` 把地址填回 IAT，原程序才能按正常方式调用 API。因此 OEP 之后 dump 的映像 IAT 通常已是可用状态。
- **RETN 落地**：修复完成后壳在 0x101FEAF 处 `retn`，从栈上弹出事先压入的 OEP；示例 notepad 落到 0x100739D，即原程序入口。壳尾用 `ret` 而不是 `jmp` 是为了混淆静态跳转分析。

## 触发条件

- 目标为 32 位 UPack 压缩 PE（可用头部特征确认，见关联卡），需要动态调试还原原程序。
- 调试器能正确解析或手工指定修正后的真实 EP；样本无强反调试/反 dump（原文环境为 Windows XP + OllyDbg，需先关闭/信任杀软，因为 UPack 样本多被杀软判为恶意）。
- 允许内存 dump 与 IAT 校验工具（Scylla/ImportREC）参与。

## 利用步骤

1. 用新版 OD/x32dbg 载入（新版 OD 已修复 UPack 的 RVA2RAW 缺陷可直接停在真实 EP；旧版按修正后的 RVA2RAW 手工在文件 0x18 对应地址（示例 0x101018）下断）。
2. 跟随入口跳板 `jmp` 进入搬运 stub，观察 `rep movs` 把尾部 0x27 字节复制到文件尾；对解码目标区（示例 0x101FE28 附近）可下内存写断点确认写入范围。
3. F8 掠过解码函数调用循环（或在循环出口条件断点），确认 `cmp edi,[esi+0x34]; jb` 循环结束后进入下一步。
4. 看到 `call ecx`（LoadLibraryA）→ `call ebp`（GetProcAddress）→ `stos dword [edi]` → `jmp` 回环 的结构即 IAT 修复循环；可让其跑完，或用条件记录断点记录函数名/返回值，确认 IAT 被填充。
5. 修复循环结束后单步到 `retn`，F7/F8 落地，栈弹出的地址即 OEP（示例 0x100739D）；核对落在原代码节且为编译器启动代码。
6. 在 OEP 处 dump 进程内存，用 Scylla/ImportREC 转储并校验 IAT（壳已填充真实地址，dump 后一般可直接使用；仍建议重建导入表以便静态分析）。

## PoC

```text
# 指令轨迹（notepad 示例，OD 观察值）
01001018  mov esi, 010011B0
0100101D  lods dword [esi]
0100101E  push eax
0100101F  push dword [esi+0x34]
01001022  jmp 010010A0
010010A0  ... rep movs dword [edi], [esi]   ; 复制 0x27 字节到文件尾
010010D8  ... rep stos / shl eax,0xA ...    ; 头部解码区
0101FD13  pop eax; lea edx,[ebx+eax*4+0x58]; call [esi]  ; 解码函数
0101FE5B  stos byte [edi]; cmp edi,[esi+0x34]; jb 0101FD13
0101FE93  call ecx            ; KERNEL32.LoadLibraryA
0101FEA9  push ebx
0101FEAA  call ebp            ; GetProcAddress
0101FEAC  stos dword [edi]    ; 写 IAT
0101FEAD  jmp 0101FE96        ; 下一个函数
0101FEAF  retn                ; -> 0100739D (OEP)
```

说明：以上为原文/截图中的实际地址轨迹，非攻击脚本；不同样本地址会变化，按结构特征识别各阶段。

## 变体与关联

- **前置步骤**：为何 EP 在 0x1018/文件 0x18、头部为何可执行、导入表为何没有 NULL 结尾，见 [[code-analysis-reverse-unpacking-upack-overlapped-pe-header-ep]]。
- **同类壳对照**：UPX 手动脱壳（ESP 断点 + Scylla）、ASPack/NSpark 单步到壳尾 F4 跳入、二次断点法（.rsrc→.code）、一步直达法（搜 POPAD/JMP/CALL）、FSG 条件记录断点收集 GetProcAddress 地址——UPack 的特殊点在于解码代码藏在 PE 头、IAT 修复循环明显且壳尾用 `retn`。
- **IAT 修复**：若 dump 后 IAT 不可用，参照 IAT 重定向修复卡用 ImportREC/Scylla 重建。

## 检测与防御

- **检测（运行时行为）**：进程启动初期在 PE 头/文件尾区域执行代码、向原代码节写入并解密字节、循环调用 `LoadLibraryA`+`GetProcAddress` 后把结果写入 IAT——都是自解压壳的典型行为；内存镜像的节区熵与磁盘文件不一致、OEP 指向地址与磁盘 EP 不同可作辅助判据。
- **防御（防护方）**：压缩壳不构成安全边界；可对入口区做完整性校验、反调试（`IsDebuggerPresent`/PEB/时间差）、IAT 加密与 stub 多态化提高脱壳成本。
- **分析侧注意**：UPack 样本多被 AV 判黑，调试前在隔离环境操作；壳解码算法原文未完全展开，若需还原算法应单独逆向解码函数（本卡仅覆盖到 IAT 修复与 OEP）。
