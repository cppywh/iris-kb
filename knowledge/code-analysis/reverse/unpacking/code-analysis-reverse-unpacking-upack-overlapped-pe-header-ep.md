---
id: code-analysis-reverse-unpacking-upack-overlapped-pe-header-ep
title: UPack 变形 PE 头静态解析：重叠 DOS/NT 头、重叠节区与导入表截断，修正 RVA2RAW 后定位真实 EP
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: upack-overlapped-pe-header-rva2raw-ep
aliases:
- UPack 文件头解析
- UPack 重叠文件头
- e_lfanew 0x10
- SizeOfOptionalHeader 被篡改
- 重叠节区
- UPack RVA2RAW 修正
- UPack 真实入口点
tags:
- reverse
- unpacking
- upack
- pe-header
- rva2raw
- overlapped-sections
- import-table
- malware-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V800
  verified_at: '2026-11-15T04:33:53+08:00'
  notes: 已对照原文与30张图片核对；静态解析细节（e_lfanew=0x10、SizeOfOptionalHeader=0x148、NumberOfRvaAndSizes=0xA、节1/节3重叠、Name=0x2 指向 MZKERNEL32.DLL、EP 0x1018->RAW 0x18）均与截图一致；未实际跑样本复现
---

## 一句话结论

UPack 压缩后的 PE 头被故意扭曲：`e_lfanew=0x10` 让 NT 头压进 DOS 头、`SizeOfOptionalHeader` 扩到 0x148 把解码 stub 藏进可选头空隙、`NumberOfRvaAndSizes` 减到 0xA 使后 6 个数据目录槽可作代码区、第一与第三节区共享同一段 Raw 数据、导入表用节区边界代替 NULL 描述符结尾；标准 PE 模板/旧版调试器按常规假设计算 RVA2RAW 会落到乱码，需按 `FileAlignment` 修正 `PointerToRawData`（非 0x200 整数倍时按 0 处理）才能算出真实 EP（示例 RVA 0x1018 → 文件 0x18）。

## 原理

- **UPack 打破的五条常规假设**：DOS 头固定 0x40 字节且 NT 头紧随其后；OptionalHeader 固定 0xE0 字节；数据目录固定 16 项；节区 Raw 数据互不重叠；`RAW = RVA - VirtualAddress + PointerToRawData` 总是成立。Windows 装载器只按结构体字段办事，不按惯例校验，所以这些问题文件仍能正常装载执行。
- **重叠文件头**：DOS 头中真正被装载器使用的只有 `e_magic`（MZ）与 `e_lfanew`（NT 头偏移）。UPack 把 `e_lfanew` 设为 0x10，NT 头直接写在 DOS 头的保留字段区里，DOS 头大部分字段被复用；010Editor 的 PE 模板等按「DOS 头 0x40 字节」硬编码的解析器随即错位失败，而 Windows/Stud_PE 这类按 `e_lfanew` 定位的解析器仍能读出结构。
- **拉长的可选头**：节表起点由 `FILE_HEADER.SizeOfOptionalHeader` 决定（`0x28 + SizeOfOptionalHeader`），并非固定 0xE0。UPack 把它设为 0x148，节表起始推到 0x170；而 OptionalHeader 实际有效内容因 `NumberOfRvaAndSizes=0xA` 只到约 0xD8，0xD8~0x170 这段装载器不关心（含第 11~16 个数据目录槽）的空间被填入解码 stub（调试器中可见 `rep stos`/`shl eax,0xA` 等搬运与解码指令）。装载器按字段值定位节表，因此照常工作。
- **截断数据目录**：数据目录项数由 `NumberOfRvaAndSizes` 决定（正常 0x10）。本例为 0xA，LOAD_CONFIG(10) 之后 6 个目录槽被装载器忽略，正好让给解码代码，省出头部空间。
- **重叠节区**：三个节区中，节 1（VA 0x1000、VirtualSize 0x14000、Raw 0x10、RawSize 0x1F0）与节 3（VA 0x27000、VirtualSize 0x1000、Raw 0x10、RawSize 0x1F0）共享文件偏移 0x10~0x200 的同一段字节，映射到两个不同虚拟地址；节 2（VA 0x15000、Raw 0x200、RawSize 0xAE28）存压缩后的原程序数据。节 1 的 VirtualSize（0x14000）大于节 2（0x12000），正是解压后代码的落脚区——运行时先把压缩数据放进节 2，再由 stub 解压进节 1 执行。
- **导入表以节区边界结尾**：导入描述符（IMAGE_IMPORT_DESCRIPTOR）被放在节尾，数组后没有常规的 NULL 描述符；描述符被节区 Raw 边界截断（FirstThunk 只剩一个 WORD 在节内），装载器继续读取时越过节边界拿到零值/无效值，等价于遇到终止描述符，从而省掉 20 字节。同时 `Name` 字段 RVA=0x2 直接指向文件开头 `4D 5A` 之后的 `KERNEL32.DLL`——DLL 名字符串藏在 DOS 魔数「MZ」后面（二进制可见 `MZKERNEL32.DLL`）；`FirstThunk` RVA=0x11E8 指向节 1 内 IAT，IAT/INT 初值指向头部的 `LoadLibraryA`/`GetProcAddress` 等函数名字符串，留给运行时壳修复。
- **RVA2RAW 为什么算错**：常规公式隐含 `PointerToRawData` 与 `FileAlignment` 对齐的假设。本例节 1 的 `PointerToRawData=0x10`、`FileAlignment=0x200`，0x10 不是 0x200 的整数倍；按常规公式 EP RVA 0x1018 → `0x1018-0x1000+0x10=0x28`，落在头部乱码处（无法反汇编），这正是 010Editor 与旧版 OD 解析/定位失败的原因。实际装载语义下该节 Raw 数据从对齐后的位置映射，公式中的 `PointerToRawData` 应按 0 计：`0x1018-0x1000+0=0x18`，此处是正常代码（`mov esi, ...; lods; push; jmp`），即真实 EP。新版 OD 修复的正是这个 RVA2RAW 转换缺陷。

## 触发条件

- 拿到疑似 UPack 压缩的 32 位 PE：010Editor PE 模板、PE 浏览工具解析报错或字段明显异常（可选头大小 0x148、节表数异常、节区 Raw 重叠），PEiD/DIE 识别为 UPack，二进制开头可见 `MZKERNEL32.DLL`。
- 需要在不运行样本的前提下确定真实入口/读懂头部布局（静态分析、取证比对、为动态调试设断点）。

## 利用步骤

1. 十六进制打开文件，确认 `4D 5A`；读偏移 0x3C 的 `e_lfanew`（UPack 典型为 0x10），据此定位 `IMAGE_FILE_HEADER`（`e_lfanew+4`），读 `NumberOfSections`、`SizeOfOptionalHeader`。
2. 从 `e_lfanew+4+20`（示例 0x28）读 OptionalHeader：`AddressOfEntryPoint`、`SectionAlignment`、`FileAlignment`、`NumberOfRvaAndSizes` 与数据目录（导入目录 RVA/Size）。
3. 节表起点 = `0x28 + SizeOfOptionalHeader`（示例 0x170）；解析各节，注意节 1 与节 3 的 `PointerToRawData`/`SizeOfRawData` 相同（共享 Raw），且 `PointerToRawData` 不满足 `FileAlignment` 对齐。
4. 按修正规则做 RVA2RAW：若 `PointerToRawData % FileAlignment != 0`，公式中按 0 计；EP RVA 0x1018 → RAW 0x18，反汇编确认是正常指令流而非乱码。
5. 解析导入表：在对应节内取描述符，`Name=0x2` 读作「`MZ` 后紧跟的 `KERNEL32.DLL`」，`FirstThunk` 定位 IAT；理解其无 NULL 终止、靠节区边界截断的设计，不要按 20 字节数组盲目遍历。
6. 以真实 EP 为起点继续动态调试（跟踪头内解码 stub → IAT 修复循环 → RETN 到 OEP，见关联卡）。

## PoC

```python
# 32 位 UPack 头部修正解析（伪代码，偏移按 IMAGE_OPTIONAL_HEADER32）
e_lfanew = u32(0x3C)                       # 0x10
size_opt = u16(e_lfanew + 4 + 16)          # 0x148
opt = e_lfanew + 4 + 20                    # 0x28
file_align = u32(opt + 0x24)               # 0x200
ep_rva = u32(opt + 0x10)                   # 0x1018
n_dirs = u32(opt + 0x5C)                   # 0x0A，仅前 10 个数据目录有效
sec = opt + size_opt                       # 0x170
# 节 1: VA=0x1000, PointerToRawData=0x10（非 0x200 倍数 → 修正为 0）
raw_ep = ep_rva - 0x1000 + 0               # 0x18
assert u32(raw_ep) and bytes_at(raw_ep)    # 正常代码，不是 0x28 处乱码
```

## 变体与关联

- **后续利用**：本卡只完成静态定位 EP；运行时解码、IAT 修复与 OEP 定位见 [[code-analysis-reverse-unpacking-upack-runtime-decode-iat-repair-oep]]。
- **同类壳/畸形 PE 思路**：UPX（直接 `upx -d`）、ASPack/NSpark（stub 解压后跳 OEP）、FSG、VMProtect 等都可先用「字段值优先于惯例」的思路手工解析头部；DOS stub 复用、节区重叠、导入表非常规结尾也是恶意样本常见反解析手法。
- **工具对比**：010Editor PE 模板按标准布局解析失败，Stud_PE/新版 OD 按字段解析成功；分析时应优先信任 `e_lfanew`、`SizeOfOptionalHeader`、`NumberOfRvaAndSizes` 等字段值，再修正 RVA2RAW。

## 检测与防御

- **检测（文件侧）**：`e_lfanew < 0x40` 的 PE、`SizeOfOptionalHeader` 异常大、`NumberOfRvaAndSizes < 0x10`、两个节区 `PointerToRawData/SizeOfRawData` 完全重叠、导入表无 NULL 终止、头部区域出现可执行代码或 API 名字符串（如 `LoadLibraryA`、`GetProcAddress`）——均为加壳/恶意文件特征，可用于 YARA/AV 规则。
- **防御（分析侧）**：自己写解析器时按装载器语义从字段值出发，不要套用「0x40 DOS 头 / 0xE0 可选头 / 0x10 目录 / 线性 RVA2RAW」等固定假设；对 `PointerToRawData` 先做 `FileAlignment` 校验。
- **防护方视角**：头部扭曲只提高静态分析成本，不构成安全边界，需配合反调试、完整性校验与代码加密。
