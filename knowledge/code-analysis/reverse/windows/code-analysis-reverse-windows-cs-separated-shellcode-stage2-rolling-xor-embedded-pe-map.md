---
id: code-analysis-reverse-windows-cs-separated-shellcode-stage2-rolling-xor-embedded-pe-map
title: CS 分离式 shellcode Stage2：滚动 XOR 解密、反向扫描定位内嵌 PE 并手工映射（区段/导入/重定位/OEP）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cs-stage2-rolling-xor-embedded-pe-manual-map
aliases:
- CS 二阶段 shellcode 分析
- 滚动 XOR 解密
- 内嵌 PE 定位
- 手工映射内嵌 PE
- 重定位表修复
- OEP 跳转
tags:
- cobalt-strike
- shellcode
- stage2
- rolling-xor
- embedded-pe
- manual-mapping
- import-table
- relocation
- reverse
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V815
  verified_at: '2026-11-15T12:35:33+08:00'
  notes: 已对照原文（1337行）与61张图逐项核对：图01/02 CS Payload 生成器分离式 x86 C；03 010editor 可见写死 User-Agent；04 随机基址/DYNAMICBASE:NO；05 运行库 /MTd；06/07 push 特征码+wininet+call ebp；08/11 PEB/LDR 遍历与 ROR 0xD 模块哈希；12/13 导出表与函数名哈希；15/16 push 返回地址+jmp 函数地址；17 InternetReadFile 循环；18 滚动 XOR（首个 DWORD 为钥匙、第二个异或得长度、新钥匙=旧数据）；19/20 反向逐字节扫描（sub ecx,1）判断 5A4D/e_lfanew 0x40~0x400/4550；21-25 PEB 解析 Kernel32 0x6A4ABC5B 与 6 个 API、校验地址、取 PE 头；26-35 分配 0x3e000、清空、复制头/区段、0x20000000 判可执行；36-44 导入表修复（LoadLibraryA/GetProcAddress 写 IAT）；45-46 重定位块结构；47-49 清空 API 槽、PE+0x28 取 OEP（OptionalHeader+0x10）、call 进入；50-55 Scylla dump 与 IMAGE_FILE_DLL；56-61 DllMain、sub_234131B、HttpOpenRequestA/HttpSendRequestA、sub_2347E9E 100+ case 分派。正文 API 哈希常量与汇编逐字一致；滚动 XOR/反向扫描/OEP 偏移、0x20000000、重定位高 4 位==3 均正确。注意：原文伪代码 GetPeAddr 用 begin++，但汇编为 sub ecx,1 递减，卡内按汇编写 begin--（正确）。dedup：最高分 code-analysis-reverse-windows-shellcode-rolling-xor-embedded-cs-pe（0.9171）为字节级 xor+add 滚动密钥的另一 CS 样本卡，无 stage2 手工映射；mz-no-embedded-pe（0.9176）与 bytewise-api loader（0.9055）机制亦不同，非重复。原文未给
    CS 版本与受影响版本，未设置 affected_versions。未验证点：未实际动态调试复现。
---

## 一句话结论

Cobalt Strike 分离式 shellcode 的第二阶段在入口先做滚动 XOR 解密，随后从内存位置反向逐字节扫描 `MZ`/`e_lfanew`/`PE` 签名定位内嵌 PE，再用 PEB+导出表哈希解析出的 kernel32 API 分配映像、复制 PE 头与区段、修复导入表和重定位表、改写 OEP 后跳入，完成不落盘的 PE 加载；理解这条链可用于样本分析、内存取证与自定义 loader 开发。

## 原理

- **滚动 XOR 解密**：解密数据前两个 DWORD 是关键——`[0]` 是初始密钥，`[1] ^ [0]` 是长度；之后每个 DWORD 满足“新数据 = 旧密钥 ^ 旧数据，新密钥 = 旧数据”，等价于以前一块密文作为下一块的密钥，形成链式异或。没有固定 XOR key，静态找密钥困难。
- **反向定位内嵌 PE**：从某个内存地址开始逐字节向前（地址递减）扫描：`WORD[base] == 0x5A4D`（`MZ`）、`DWORD[base+0x3c]`（`e_lfanew`）在 `0x40~0x3FF` 之间、`DWORD[base+e_lfanew] == 0x4550`（`PE\0\0`）同时满足才认定为 PE 起点。三个条件共同过滤误报。
- **自行解析 API**：stage2 同样是位置无关代码。通过 `fs:[0x30]` 取 PEB、`PEB+0xc` 取 `PEB_LDR_DATA`、`+0x14` 取 `InMemoryOrderModuleList` 遍历模块；模块名按“循环右移 0xD 后累加、小写减 0x20”求哈希，与函数名哈希相加后与目标常量比较。原文使用的常量包括：`LoadLibraryA 0xEC0E4E8E`、`GetProcAddress 0x7C0DFCAA`、`VirtualAlloc 0x91AFCA54`、`VirtualProtect 0x7946C61B`、`LoadLibraryExA 0x0753A4FC`、`GetModuleHandleA 0xD3324904`，Kernel32 模块哈希 `0x6A4ABC5B`。
- **手工映射**：`VirtualAlloc(NULL, SizeOfImage, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` 分配映像内存并清零；复制 PE 头（`SizeOfHeaders`）与各节（按节表），复制时检查节属性最高位（`0x20000000`）记录可执行区段（如 `.text` 等），并复制 `.rdata`/`.data`/`.reloc` 内容。
- **修复导入表**：遍历导入描述符（`DataDirectory[1]`），把 DLL 名复制到映像尾部的临时区后 `LoadLibraryA`；对每个 `_IMAGE_THUNK_DATA`，按最高位判断序号导入还是名称导入（`_IMAGE_IMPORT_BY_NAME`），`GetProcAddress` 取地址写回 IAT 槽。
- **修复重定位表**：读取 `DataDirectory[5]`。先求 `delta = 新基址 - 旧 ImageBase`；每个重定位块中，条目右移 12 位后与 `0xF` 比较，等于 3（`IMAGE_REL_BASED_HIGHLOW`）时取低 12 位作为偏移，把 `[新基址+偏移]` 处的 DWORD 加上 `delta`，即“新地址 = 旧地址 - 旧基址 + 新基址”。
- **改写 OEP 并跳入**：从可选 PE 头偏移 `0x10` 取 `AddressOfEntryPoint`，设置新映像入口后直接跳转执行；此后进入远控核心（beacon DLL）逻辑。
- **为什么这样设计**：stage1 只负责拉取 stage2，stage2 自带加密与加载器，真正 PE（beacon DLL）不落盘、不进模块链表，静态扫描与模块监控都看不到；滚动 XOR 与哈希 API 解析进一步削弱特征。

## 触发条件

- 样本为 Cobalt Strike（原文为 2022 年版本的 x86 分离式 shellcode），已通过 stage1 拉取并执行到 stage2。
- 分析环境：可在隔离虚拟机中用 x64dbg 调试，或在 stage1 `InternetReadFile` 完成后 dump 内存中的 stage2。
- 需要观察解密/映射过程时，在 `VirtualAlloc`、`LoadLibraryA`、`GetProcAddress` 与最终跳转处下断。

## 分析步骤

1. 用 x64dbg 附加 stage1，在 `InternetReadFile` 循环结束后 dump 读入的 stage2 内存（约数 MB 的 RWX 区）。
2. 把 dump 作为原始 shellcode 重新加载执行，定位入口附近的“反复横跳取 EIP”与随后解密循环；按滚动 XOR 规则还原明文。
3. 在解密后的数据上搜索 `MZ` 与 `PE` 签名，确认内嵌 PE 偏移；记录 `e_lfanew`、节表、`SizeOfImage` 与 `ImageBase`。
4. 在 `VirtualAlloc` 返回处记录映像基址与大小，观察 PE 头/区段复制；在 `LoadLibraryA`/`GetProcAddress` 下断确认导入修复。
5. 跟踪重定位修复循环：条目高 4 位为 3 时按 `delta` 修正对应 DWORD。
6. 记录最终跳转地址，与 `ImageBase + AddressOfEntryPoint` 对照；在入口处用 Scylla 转储内存 PE（原文保存为 DLL），再静态分析 DllMain 与命令分派。

## PoC

原文逆向还原的关键逻辑（非可执行利用代码）：

```c
// 滚动 XOR：newdata = oldkey ^ data; newkey = data
void decode(DWORD *start) {
    DWORD *begin = start;
    DWORD key = begin[0];
    DWORD len = begin[1] ^ begin[0];
    begin += 2;
    for (int i = 0; i < len; i++) {
        DWORD newKey = begin[i];
        begin[i] = begin[i] ^ key;
        key = newKey;
    }
}

// 反向定位内嵌 PE
PCHAR GetPeAddr(PCHAR start) {
    PCHAR begin = start;
    while (1) {
        if (*(WORD*)begin == 0x5A4D) {
            DWORD e_lfanew = *(DWORD*)((DWORD)begin + 0x3c);
            if (e_lfanew >= 0x40 && e_lfanew < 0x400) {
                if (*(DWORD*)((DWORD)begin + e_lfanew) == 0x4550)
                    return begin;
            }
        }
        begin--;
    }
}

// 重定位：新地址 = 旧地址 - 旧基址 + 新基址
// 条目高 4 位 == 3 时，取低 12 位偏移，[新基址+偏移] += delta
```

## 变体与关联

- [[code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash]]：CS 4.7 stage1（命名管道 + PEB/ROR13 + WinINet）逆向，本卡承接其 stage2。
- [[pentest-c2-shellcode-embedded-pe-bytewise-api-decrypt-loader]]：另一种“shellcode 内嵌 PE + 手动映射 + 导入修复”实现，可对比滚动 XOR、反向 PE 定位与重定位修复差异。
- [[pentest-c2-srdi-ldrp-handle-tls-data-static-tls]]、[[pentest-c2-srdi-staged-pe-data-scrub]]：反射加载后的静态 TLS 初始化与 PE 头清除等进阶处理。
- [[code-analysis-dynamic-debugging-split-shellcode-file-loader-xor]]：分片 shellcode + 块 XOR 的 loader 分析，可对照解密/执行链。
- 变体：解密方式可换成固定 XOR、RC4、AES；PE 定位可正向搜索或按偏移直接定位；导入解析可改为 PEB/EAT 哈希；执行可改为 `CreateThread`/APC/回调。

## 检测与防御

- 内存检测：扫描无模块归属的可执行内存中出现完整 `MZ`/`PE` 头、按 `VirtualAddress` 展开的区段、运行期被批量写入的 IAT 槽与重定位修正；这些是手工映射 PE 的强特征。
- 行为检测：同一非模块内存区域调用 `LoadLibraryA`/`GetProcAddress` 批量解析导入后跳入私有内存入口；`VirtualAlloc` 出现 RWX 大块分配后紧接 `memcpy` 循环。
- 静态/YARA：滚动 XOR 循环（取前两个 DWORD、链式异或）、`MZ`/`e_lfanew` 范围判断/`PE` 签名三连检查、Kernel32 哈希 `0x6A4ABC5B` 与六个 API 哈希常量组合。
- 防御：EDR 监控 RWX 内存与手工 PE 映射特征；限制 wininet 出站；对 CS 样本做内存 dump 与配置提取；升级/替换已知 CS 特征。
