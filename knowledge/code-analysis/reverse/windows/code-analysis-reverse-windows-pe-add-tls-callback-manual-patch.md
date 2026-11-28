---
id: code-analysis-reverse-windows-pe-add-tls-callback-manual-patch
title: 手工给已有 PE 添加 TLS 回调：扩节区 + TLS 目录 + IMAGE_TLS_DIRECTORY + PEB 反调试代码
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pe-add-tls-callback-manual-patch
aliases:
- 手工添加 TLS 回调
- PE 增加 TLS 表
- IMAGE_TLS_DIRECTORY 手工构造
- 扩展节区写 TLS 回调
- TLS 回调反调试代码
tags:
- windows
- pe
- tls
- tls-callback
- anti-debug
- pe-patch
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V781
  verified_at: '2026-11-14T20:31:11+08:00'
  notes: 已对照原文与全部20张截图核对：数据目录VirtualAddress=C200/Size=18（图9）、IMAGE_TLS_DIRECTORY在FOA 0x9200、回调数组在FOA 0x9224（图10）、IAT 0x80E8/0x8028（图17/18）、弹窗yms/youngmith（图20）均一致；修正PoC段回调数组偏移0x9220→0x9224；原文RVA/FOA写反已按截图换算；未实际执行样本
---

## 一句话结论

对任意已编译 PE，只要扩展最后一个节区、把可选头数据目录索引 9（TLS）指向新写入的 `IMAGE_TLS_DIRECTORY`、再让 `AddressOfCallBacks` 指向一段自编回调机器码，就能在不改源码的情况下给程序加上「OEP 之前执行」的 TLS 回调；示例回调在 `Reason==DLL_PROCESS_ATTACH` 时读 `PEB.BeingDebugged`，命中调试器就弹窗并 `ExitProcess`，实测断点先于 main 命中。

## 原理

- **执行时机**：Windows 加载器在映射映像、处理导入之后、跳转 `AddressOfEntryPoint`（OEP）之前，遍历 TLS 目录 `AddressOfCallBacks` 指向的、以 NULL 结尾的函数指针数组，以 `DLL_PROCESS_ATTACH`(1) 调用每个回调；之后线程创建/销毁时以 `DLL_THREAD_ATTACH`(2)/`DLL_THREAD_DETACH`(3)、进程退出时以 `DLL_PROCESS_DETACH`(0) 再次调用。简单程序的「打开到结束」会触发两次以上，回调需要按 `Reason` 过滤。
- **三样东西即可生效**：加载器只认数据目录与结构体内容，不要求 TLS 表由编译器生成。手工添加只需：① 打开可选头数据目录第 9 项 `IMAGE_DIRECTORY_ENTRY_TLS`（VirtualAddress 填结构体的 RVA，Size=0x18）；② 写入一个 `IMAGE_TLS_DIRECTORY32`，其中 `AddressOfCallBacks` 等字段是 **VA**；③ 写入回调地址数组（以 NULL 结尾）与回调代码本身。
- **空间来源**：改最后一个节区头，把 `SizeOfRawData` 按 FileAlignment 扩大并追加填充字节；同时给节区属性加上 `IMAGE_SCN_CNT_CODE(0x20)|IMAGE_SCN_MEM_EXECUTE(0x20000000)|IMAGE_SCN_MEM_WRITE(0x80000000)`，使新区域可执行可写。
- **为什么必须走 IAT 调用 API**：user32/kernel32 的运行时加载基址受 ASLR 影响、且静态写死的系统 DLL 地址在加载时会变，直接 `call` 绝对地址不可靠；`call dword ptr ds:[IAT条目]` 由加载器在启动时把真实函数地址填进 IAT，等价于正常导入调用。
- **为什么反调试有效**：常规调试习惯在 `main`/OEP 下断点，TLS 回调在 OEP 之前就已执行；回调读 `PEB.BeingDebugged`（32 位 fs:[0x30]+2）非 0 即认为被调试，弹窗后退出，分析者根本到不了主逻辑。这是 PE 格式提供的合法早期执行入口，不是漏洞。

## 触发条件

- 目标为 32/64 位 Windows PE（EXE/DLL），文件可修改（补丁或重新打包）。
- 最后一个节区可扩展或文件尾可追加按 FileAlignment 对齐的数据；节区表与可选头可编辑。
- 程序无数字签名/完整性校验，否则修改后校验失败。
- 需要 OEP 前执行代码（反调试、环境检测、解密后续代码）的 CTF/恶意样本场景。

## 利用步骤

以 32 位 PE、ImageBase 0x40000000、最后节区 `.rsrc`（VirtualAddress 0xC000、PointerToRawData 0x9000、SizeOfRawData 0x200、Characteristics 0x40000040）、FileAlignment 0x200 为例：

1. **扩节区**：`.rsrc` 的 `SizeOfRawData` 由 0x200 改为 0x400；Characteristics 加 `0x20|0x20000000|0x80000000`，即 0x40000040 → 0xE0000060。
2. **打开 TLS 目录**：数据目录第 9 项填 `VirtualAddress = 0xC200`、`Size = 0x18`（原文正文把 RVA/FOA 写反，按截图地址换算实际为 RVA 0xC200、FOA 0x9200）。
3. **追加数据**：在文件尾追加 0x200 个 0 字节满足对齐，在文件偏移 0x9200（RVA 0xC200）写 `IMAGE_TLS_DIRECTORY32`：
   - `StartAddressOfRawData = 0x0040C218`、`EndAddressOfRawData = 0x0040C21C`、`AddressOfIndex = 0x0040C220`、`AddressOfCallBacks = 0x0040C224`、`SizeOfZeroFill = 0`、`Characteristics = 0`（前四个字段是 VA）。
   - 0x40C224 处放回调数组 `{0x0040C230, 0x00000000}`（必须以 NULL 结尾）。
   - 0x40C230 处先写占位字节 `C2 0C 00 00`（`retn 0xC`，TLS 回调共 0xC 字节参数，直接返回不影响程序启动）。
4. **写回调代码**：调试器加载后在 0x40C230 下断点，用汇编功能写入：

   ```asm
   cmp dword ptr ss:[esp+8], 1      ; Reason == DLL_PROCESS_ATTACH
   jne 0x40C25F
   mov eax, dword ptr fs:[0x30]     ; PEB
   cmp byte ptr ds:[eax+2], 0       ; PEB.BeingDebugged
   je  0x40C25F
   push 0
   push 0x40C270                    ; 标题 "yms"
   push 0x40C280                    ; 文本 "youngmith"
   push 0                           ; hWnd = NULL
   call dword ptr ds:[0x4080E8]     ; IAT: MessageBoxA
   push 1
   call dword ptr ds:[0x408028]     ; IAT: ExitProcess
   0x40C25F: retn 0xC
   ```

   字符串写在 0x40C270（"yms"）与 0x40C280（"youngmith"）。
5. **保存并验证**：调试器在 main 之前的断点命中，步进后弹出标题 "yms"、文本 "youngmith" 的消息框，证明回调先于 OEP 执行且检测到了调试器。

## PoC

原文无脚本化 PoC，直接用十六进制编辑器与调试器汇编完成；关键字节布局如下（偏移仅对原文示例文件成立）：

```text
FOA 0x9200 (RVA 0xC200) IMAGE_TLS_DIRECTORY32:
18 C2 40 00   # StartAddressOfRawData = 0x0040C218
1C C2 40 00   # EndAddressOfRawData   = 0x0040C21C
20 C2 40 00   # AddressOfIndex        = 0x0040C220
24 C2 40 00   # AddressOfCallBacks    = 0x0040C224
00 00 00 00   # SizeOfZeroFill
00 00 00 00   # Characteristics
FOA 0x9224: 30 C2 40 00 00 00 00 00   # 回调数组 {0x0040C230, NULL}（0x9220–0x9223 为零填充）
FOA 0x9230: C2 0C 00 00               # 占位 retn 0xC
```

回调机器码实测可由上述汇编在调试器中直接生成并保存回文件。换目标文件时需按新节区的 RVA/FOA 与 ImageBase 重新换算所有地址。

## 变体与关联

- **存放位置**：最后节区尾部已有空白、扩最后一个节区（本文）、新增节区（需同步改节区数量、SizeOfImage、节区头表，最干净但最复杂）。
- **注册方式**：源码 `.CRT$XLX` + `_tls_used` 注册（见 [[code-analysis-reverse-windows-pe-tls-callback-pre-oep]]）；手工构造 TLS 目录（本文）；壳/加载器运行时动态注册。
- **回调内容**：`IsDebuggerPresent`/`CheckRemoteDebuggerPresent`、PEB 字段、时序检测、解密后续代码、写内存/注入；检测命中后可以弹窗、`ExitProcess`、或改变后续解密密钥。
- **64 位差异**：`IMAGE_TLS_DIRECTORY64` 前四字段为 8 字节、数据目录 Size=0x28；x64 调用约定下 `Reason` 在 EDX（RCX=DllHandle、RDX=Reason、R8=Reserved），PEB 取 `gs:[0x30]`；回调结尾用 `ret` 而非 `retn 0xC`。
- **关联**：[[code-analysis-reverse-anti-debug-tls-callback-pe-null-patch]]（分析侧：清零 TLS 目录/回调数组绕过同类反调试）；[[code-analysis-reverse-windows-pe-tls-callback-decoy-main-remote-thread-injection]]（TLS 回调隐藏注入逻辑）；[[code-analysis-reverse-anti-debug-peb-fields-patch]]（PEB 字段检测与绕过）。
- **边界**：签名程序修改后签名失效；节区属性漏掉可执行位会在 DEP 下失败；`AddressOfCallBacks` 误写 RVA 会导致加载失败或跳飞；回调在所有 `Reason` 下都会被调用，未过滤会在线程 attach/detach 时重复触发。

## 检测与防御

- **静态检测**：数据目录第 9 项指向文件尾部/新节区等非常规位置；回调数组指向非 CRT 代码；回调函数引用 fs:[0x30]/gs:[0x30] 或 IAT 中的 `MessageBoxA`/`ExitProcess`；节区 `SizeOfRawData` 被扩大且 Characteristics 同时含可写与可执行位。
- **动态检测**：监控 OEP 之前的 API 调用（调试检测、弹窗、进程退出）与 TLS 阶段的 RWX 内存；EDR 对「入口点前调用 ExitProcess」的样本告警。
- **防御（分析侧/合法软件）**：程序做数字签名与完整性校验；分析恶意样本时在 TLS 回调入口下断点，或按 [[code-analysis-reverse-anti-debug-tls-callback-pe-null-patch]] 清零目录绕过；逆向时先用 PE 工具查看数据目录第 9 项，避免漏掉 OEP 前逻辑。
