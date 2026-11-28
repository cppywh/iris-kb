---
id: code-analysis-reverse-windows-cobaltstrike-stageless-artifact-patch-header-xor-beacon
title: CobaltStrike Stageless artifact 逆向：在 big Loader 中定位 1024 个 A 的 Patch 点，按 20 字节头（GetProcAddress 槽指针/长度/4 字节 XOR key/API 结果）还原加密的 beacon
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cobaltstrike-stageless-artifact-patch-header-xor-beacon
aliases:
- Stageless Beacon 生成流程
- artifact64big.exe 结构
- 1024 个 A Patch 点
- CS loader 头部解析
- beacon payload XOR key
- GetModuleHandleA GetProcAddress 槽
tags:
- windows
- cobalt-strike
- stageless
- artifact
- loader
- reverse-engineering
- xor
- beacon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V849
  verified_at: '2026-11-16T06:55:30+08:00'
  notes: 已对照 10232 原文全文与 32 张图片逐项核对：img 24 输出类型→artifact64big.exe/artifact64svcbig.exe/artifact64big.x64.dll（32 位同理，stageless 带 big）、img 25/26 随机 4 字节 key 与 beacon 循环 XOR、img 27 patchArtifact 的 indexOf(repeat('A',1024))、小端 addInteger(off+16)/beacon 长度/4 字节 key/GetModuleHandleA/GetProcAddress 两个 getLoaderHint 槽（无 hint 写 0）/异或后 beacon/试用版 EICAR 尾、img 28 replaceAt+fixChecksum、img 29 beacon.x64.dll 导出 ReflectiveLoader+90 CC 占位、img 30/31 artifact64big.exe 0x2600 处 1024 个 41 与生成文件同偏移头部+密文对比，均与卡片一致；exportBeaconStage 4096 随机填充+^46、toPatch、PE pre/post_process、BeaconRDLL/引导头/三份 ReflectiveLoad 资源亦一致。已修正卡片三处推断/笔误：(1) 把 GetModuleHandleA/GetProcAddress 的『解析值/解析结果』改为与源码函数一致的 loader hint（ASLR 下生成端不可能预解析目标进程 API 地址），(2) 明确 1024 个 A 位于 Loader 模板、生成后该偏移已被头部+密文覆盖，PoC 改为『模板定位 off、从生成文件读取头部解密』并给出 u32@x==x+16 自指启发式（原 PoC 对已生成 artifact 搜 A 不可行），(3) 触发条件相应改为『同版本模板可用于确定偏移、头部保持自指结构』。原文未标注 CS 版本，affected_versions 留空正确。dedup 报告 duplicate 为自身自匹配，最近候选为 stage 版 artifact/stage 混淆与内存规避卡，机制不同；关联卡 code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash
    等均存在；dup-scan.json 无涉及本篇 pair。
---

## 一句话结论

CobaltStrike 生成 stageless 可执行文件时，先取对应的 `artifact32/64big.exe`（或 `big.x64.dll`）作为 Loader，在其中搜索 1024 个连续 `0x41`（`A`）作为 Patch 点，把 beacon 整体用 4 字节随机 key 循环 XOR 后接到一个 20 字节头之后写回：头部依次是“指向 GetProcAddress 槽的地址（Patch 点+16）”“beacon 长度”“4 字节 XOR key”“GetModuleHandleA loader hint”“GetProcAddress loader hint”（无 hint 时为 0）。生成后的 artifact 在该偏移处已被头部与密文覆盖，离线还原需用同版本 Loader 模板确定 Patch 偏移，或用“DWORD 值=所在偏移+16”的自指结构启发式直接定位；据此可以解密出内嵌的 beacon DLL，也能理解 stage 与 stageless Loader 的命名/结构差异。

## 原理

- **生成入口**：`WindowsExecutableStageDialog.dialogAction/dialogResult` 根据界面的 Listener 与输出类型调用 `listener.export(arch)`；对 `windows/beacon_http/reverse_http` 等 stageless payload，`exportBeaconStageHTTP` 选择 `resources/beacon.x64.dll`（或 `beacon.dll`）并调用 `pe.process`。
- **Beacon 处理**：`exportBeaconStage` 把 C2Profile 序列化为 4096 字节（不足随机填充，逐字节 XOR 0x2E），按 `AAAABBBBCCCCDDDDEEEEFFFF` 标记替换进 beacon.dll；`pe.pre_process` 按 profile 的 stage.* 选项改 PE（userwx/image_size/compile_time/obfuscate/name/checksum/module/rich_header/entry_point 等）；`pe.post_process` 调用 `BeaconRDLL` 添加 ReflectiveLoader 与引导头：先 `PEParser` 找导出函数 `ReflectiveLoader` 的偏移，再生成覆盖 PE 头的引导跳板（用 PE 头原始字节当指令，跳到 ReflectiveLoader），并按 `.stage.allocator` 选择 HeapAlloc/VirtualAlloc/MapViewOfFile 三份 ReflectiveLoad 实现之一。
- **Loader 选择**：stageless 的 Loader 资源名带 `big`：x64 用 `artifact64big.exe`/`artifact64svcbig.exe`/`artifact64big.x64.dll`，x86 用 `artifact32big.exe` 等；stage 版本没有 `big` 后缀。
- **Patch 算法**：`patchArtifact` 读取 Loader 字节，`indexOf("A"*1024)` 找到 Patch 点偏移 `off`；随机 4 字节 key `k`，`xorBeacon[i] = beacon[i] ^ k[i % 4]`；构造 Packer：`addInteger(off + 16)`、`addInteger(beacon.length)`、`addString(k, 4)`、`addInteger(GetModuleHandleA loader hint)`、`addInteger(GetProcAddress loader hint)`，再接 `xorBeacon`（试用版还在末尾追加 EICAR 字符串）；最后 `replaceAt(loader, patch, off)` 并修正校验和写文件。
- **为什么头部有 `off+16`**：Loader 运行时从 Patch 点读到的第一个 DWORD 就是 `Patch点+16`，它正好指向 GetProcAddress hint 字段，Loader 可据此自定位并取到 GetModuleHandleA/GetProcAddress 两个 hint 字段；两个 hint 由 `BeaconLoader.getLoaderHint` 生成，生成时未提供则写 0。
- **beacon.dll 的占位**：beacon.x64.dll 的 `ReflectiveLoader` 导出处是一串 `90 CC` 占位，供生成时替换为实际 ReflectiveLoad 代码与引导头；因此定位导出表 + `90 CC` 也能确认“未处理/已处理”的 Beacon 模板。

## 触发条件

- 拿到 CS 生成的 stageless artifact（exe/dll/服务 exe）或 loader 模板/beacon.dll。
- artifact 未被深度定制或二次打包（同版本 Loader 模板中 1024 个 A 的 Patch 点可用于确定偏移，生成后的头部保持自指结构，key 仍为 4 字节循环 XOR）。
- 需要离线还原内嵌 beacon、做检测规则或理解 Loader 行为；具备基础逆向能力。

## 利用步骤

1. 用同版本 Loader 模板（`artifact64big.exe`）搜索 1024 字节连续 `0x41`（`A`）得到 Patch 偏移 `off`（CS 4.x 为 0x2600）；生成后的 artifact 在该偏移处已被 20 字节头+密文覆盖，也可用“某 DWORD 值 = 其文件偏移 + 16”的自指结构启发式直接定位。
2. 从**已生成 artifact** 的 `off` 起按小端读取：`u32 self_ptr`（应等于 `off+16`）、`u32 beacon_len`、4 字节 `key`、`u32 GetModuleHandleA hint`、`u32 GetProcAddress hint`，随后是 `beacon_len` 字节密文。
3. 用 `key[i % 4]` 循环 XOR 密文字节，得到 beacon DLL/stage 明文；检查 MZ/PE 头。
4. 对 beacon 明文继续按 C2Profile 规则解析：搜索 `AAAABBBBCCCCDDDDEEEEFFFF` 标记，取 4096 字节 XOR 0x2E 得到 TLV 配置（见关联卡）；ReflectiveLoader 代码与引导头位于导出函数区域。
5. 动态验证：在 Loader 中跟踪 Patch 点读取与 XOR 循环，确认 key 与长度；或在内存中 dump 解密后的 beacon。

## PoC

```python
import struct
tmpl = open('artifact64big.exe','rb').read()      # 同版本 Loader 模板，用于确定 Patch 偏移
off = tmpl.find(b'A' * 1024)                       # CS 4.x 为 0x2600
data = open('generated.exe','rb').read()           # 已生成的 stageless artifact（同架构/同 Loader）
self_ptr, beacon_len = struct.unpack_from('<II', data, off)
assert self_ptr == off + 16                        # 自指结构校验
key = data[off+8:off+12]
gmh, gpa = struct.unpack_from('<II', data, off+12)
enc = data[off+20:off+20+beacon_len]
beacon = bytes(b ^ key[i % 4] for i, b in enumerate(enc))
print(hex(self_ptr), hex(beacon_len), key.hex(), hex(gmh), hex(gpa))
open('beacon.dll','wb').write(beacon)   # 应为 MZ/PE
```

若没有 Loader 模板，可在生成后的 artifact 中扫描满足 `u32@x == x + 16` 的位置作为候选 Patch 点，再按 `beacon_len` 合理（如百 KB 级）且密文高熵过滤。

头部布局：

```text
off+0  : u32  self_ptr = off + 16（指向 GetProcAddress 槽）
off+4  : u32  beacon_len
off+8  : 4B   XOR key
off+12 : u32  GetModuleHandleA loader hint（无 hint 为 0）
off+16 : u32  GetProcAddress loader hint（无 hint 为 0）
off+20 : beacon_len 字节 XOR(key[i%4]) 的 beacon
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-cobaltstrike-beacon-c2profile-settings-tlv-parse]]（还原出的 beacon 内 C2Profile 的 TLV 解析）；[[pentest-c2-c2profile-settings-structure-rewrite-beaconeye-bypass]]（运行时 profile 结构改写绕过内存检测）；[[code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash]]（stage 版 artifact.exe 的命名管道 stager 逆向）。
- 变体：输出类型不同会换用 `artifact*big.x64.dll`/服务 exe/PowerShell 资源；32 位与 64 位仅在资源名与引导头字节上不同，Patch 头布局一致。
- 变体：CS 试用版会在 Patch 数据末尾追加 EICAR 测试字符串；定制 Loader 可能改变 Patch 点的 A 数量、key 长度或头部字段顺序，需要按实际 Loader 重新分析。
- 边界：若 artifact 被加壳、二次加密或换用自定义 Loader，1024 个 A 的特征可能不存在；两个 API hint 为 0 属于正常（生成时未提供），而非解析失败。

## 检测与防御

- 检测：在 stageless artifact 中搜索 1024 个 `0x41` 或“`self_ptr == 位置+16` + 紧随 4 字节 key + 高熵 beacon”的结构；YARA 覆盖 `AAAABBBBCCCCDDDDEEEEFFFF`、`90 CC` ReflectiveLoader 占位与引导头字节序列。
- 检测：内存侧关注反射加载、私有可执行内存、与 C2Profile 槽位结构匹配的配置块。
- 防御：以行为链与网络侧特征为主；对下载的可执行文件做 PE 头/节区异常与高熵尾部检查；EDR 监控 Loader 的解密循环与 ReflectiveLoad 调用。
- 红队注意：自定义 Loader/加密需同步修改生成端，保持头部字段与 Loader 解析逻辑一致；上线前回归 C2 功能与查杀效果。
