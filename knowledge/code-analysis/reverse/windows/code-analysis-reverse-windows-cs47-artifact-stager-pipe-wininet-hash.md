---
id: code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash
title: Cobalt Strike 4.7 Artifact.exe Stager 逆向：命名管道传递并解密执行 shellcode，PEB+ROR13 解析 wininet API 拉取 beacon
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cs-artifact-stager-pipe-decrypt-wininet-hash
aliases:
- CS 4.7 stager 逆向
- artifact.exe stager
- MSSE 命名管道
- WriteShellcodeToPipe
- DecryptAndExecShellcode
- ROR13 API hash
- InternetOpenA stager
- shellcode PEB 遍历
tags:
- cobalt-strike
- stager
- shellcode
- named-pipe
- peb
- ror13
- wininet
- reverse
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: Cobalt Strike 4.7
verification:
  verified_by: verifier-V758
  verified_at: '2026-11-14T14:02:04+08:00'
  notes: 已对照原文与26张截图逐图核对：Windows Stager Payload/x64 EXE 生成（img01-02）、main->sub_4017F8（img03）、GetTickCount()%0x26AA + 9 个 %c 的 \.\pipe\MSSE-%d-server 格式串（img04-05）、CreateThread(CreatePipeAndWrite_0)->WriteShellcodeToPipe_401630 的 CreateNamedPipeA/ConnectNamedPipe/WriteFile（img06-09）、ShellcodeExec_4017A6 malloc+ReadShellcodeFromPipe_401704 读管道（img10-11）、DecryptAndExecShellcode_401595 的 VirtualAlloc RW+XOR key[i&3]+VirtualProtect RX+CreateThread（img12）、R9=0xA0000 明文 shellcode（img13）、PEB/LDR/InMemoryOrder/ROR13/EAT 指令链（img14-16）、wininet LoadLibraryA/InternetOpenA/InternetConnectA(192.168.206.129)/HttpOpenRequestA(/FMAu)/HttpSendRequestA/UA（img17-21）、VirtualAlloc+InternetReadFile 循环+跳入 0x3750000（img22-24）、CFF .text 提取与 teamserver 上线（img25-26）。修正：%c 由 10 改 9（放大截图确认 9 个）、R9 示例 0xA000 改 0xA0000、管道号 n=GetTickCount()%0x26AA、步骤2 线程函数改为 CreatePipeAndWrite_0（内部调 WriteShellcodeToPipe_401630）。affected_versions 按原文显式 CS 4.7 设为 Cobalt Strike 4.7。3 个跳过项已抽查：PIC shellcode 卡、ROR13 blobrunner 卡、EAT 解析卡、Artifact
    Kit 管道特征卡均覆盖对应内容。dedup 为 new。未验证点：未复跑样本；C 重写章节未逐行核对（归既有 PIC 卡）。
---

## 一句话结论

Cobalt Strike 4.7 由 Windows Stager Payload 生成的 64 位 `artifact.exe` 本质是加载器：主函数通过 `\\.\pipe\MSSE-<n>-server`（n=GetTickCount()%0x26AA）命名管道把内嵌 shellcode 交给另一线程，读取后在 `DecryptAndExecShellcode` 中解密并 `CreateThread` 执行；这段位置无关 shellcode 遍历 PEB→Ldr→模块链表，按 ROR13 模块/函数哈希解析 `LoadLibraryA`/`InternetOpenA`/`InternetConnectA`/`HttpOpenRequestA`/`HttpSendRequestA`/`VirtualAlloc`/`InternetReadFile`，用 wininet 建立 HTTP 会话下载 beacon 到可执行内存后跳转。

## 原理

- **Stager 与 loader 分离**：CS 的 EXE stager 由“加载器 + 内嵌 shellcode”组成。加载器负责把 shellcode 送入执行上下文；真正的拉取 beacon 逻辑在 shellcode 里。这样即使加载器实现多样，核心 stager 仍可复用。
- **命名管道落地**：`sub_4017F8` 先取系统时间戳（`GetTickCount() % 0x26AA`），用 9 个 `%c` 拼出 `\\.\pipe\` 前缀并 `sprintf` 成 `\\.\pipe\MSSE-3410-server`；`CreateThread` 启动 `CreatePipeAndWrite` → `WriteShellcodeToPipe_401630`（`CreateNamedPipeA`/`ConnectNamedPipe`/循环 `WriteFile`）写入内嵌加密 shellcode；主线程走 `ShellcodeExec_4017A6` → `ReadShellcodeFromPipe_401704`（`CreateFileA`/循环 `ReadFile`）读回后交给 `DecryptAndExecShellcode_401595`。
- **解密与执行**：`DecryptAndExecShellcode` 先 `VirtualAlloc(0, size, 0x3000, 4)` 分配 RW 内存，逐字节 `dst[i] = src[i] ^ key[i & 3]`（4 字节循环 XOR 密钥），再 `VirtualProtect(..., 0x20, ...)` 改为 RX，最后 `CreateThread(..., StartAddress, dst, ...)` 执行解密后的 shellcode；调试时可在 `CreateThread` 调用处从 R9/参数读出明文 shellcode 起始地址。
- **Shellcode 为什么必须自解析 API**：shellcode 是地址无关代码，注入后没有导入表/重定位，不能直接 `call [IAT]`。因此通过 `gs:[0x60]` 取 PEB、`PEB+0x18` 取 `PEB_LDR_DATA`、`+0x20` 取 `InMemoryOrderModuleList`，遍历模块并计算模块名 ROR13 哈希；再从模块基址 `+0x3C` 找 PE 头、`OptionalHeader.DataDirectory[0]` 找导出表，遍历 `AddressOfNames` 计算函数名哈希，按“模块 hash + 函数 hash”匹配目标 API。
- **ROR13 哈希**：每读一个字符先 `ror hash, 13` 再累加字符（小写转大写，减 0x20）；模块名与函数名分别计算后相加比较。文章使用的函数 hash 表：`LoadLibraryA 0x0726774C`、`InternetOpenA 0xA779563A`、`InternetConnectA 0xC69F8957`、`HttpOpenRequestA 0x3B2E55EB`、`HttpSendRequestA 0x7B18062D`、`VirtualAlloc 0xE553A458`、`InternetReadFile 0xE2899612`。
- **拉取流程**：`LoadLibraryA("wininet.dll")` → `InternetOpenA` 初始化 → `InternetConnectA` 连接 C2 → `HttpOpenRequestA` 建请求 → `HttpSendRequestA` 发送（默认 profile 下 URI 需满足 checksum8 校验）→ `VirtualAlloc` 分配内存 → 循环 `InternetReadFile` 读 beacon → 跳入 beacon 内存，后续由 beacon 自身解密/反射加载上线。
- **分析价值**：管道名与 `MSSE-` 前缀、wininet API 组合、ROR13 常量都是 CS stager 的稳定指纹；理解后可用于样本分析、流量/主机检测，或用 C 重写等价 stager。

## 触发条件

- 目标样本为 Cobalt Strike 4.x（文中 4.7）Windows Stager Payload 生成的 EXE/DLL。
- 具备静态分析（IDA/Ghidra）与动态调试（x64dbg/WinDbg）环境；允许运行样本（隔离环境）。
- 需要观察解密后 shellcode 时，可在 `CreateThread` 调用处下断并读取 R9/线程参数指向的缓冲区。

## 分析步骤

1. 基础信息：样本 `artifact.exe`，64 位 PE；入口 `main` 直接调用 `sub_4017F8`。
2. 看 `sub_4017F8`：取系统时间戳 → `CreateThread`；线程函数为 `CreatePipeAndWrite_0`（内部调用 `WriteShellcodeToPipe_401630`），拼接管道名 `\\.\pipe\MSSE-<id>-server`。
3. 跟踪 `WriteShellcodeToPipe_401630`：`CreateNamedPipe` 后循环 `WriteFile` 写入内嵌 shellcode 缓冲区。
4. 跟踪 `ShellcodeExec_4017A6`：`CreateFile` 打开同名管道读回 shellcode，调用 `DecryptAndExecShellcode_401595`。
5. 在 `CreateThread` 处下断：解密后的 shellcode 起始地址保存在 R9（线程参数），dump 该缓冲区得到明文 shellcode。
6. 对 dump 的 shellcode 按 raw/位置无关方式反汇编：定位 PEB 遍历（`gs:[0x60]`）、ROR13 循环、导出表三级索引与 push hash/call 的 API 调用点。
7. 按 hash 表还原 API 顺序，确认 wininet 连接参数（主机、端口、URI、UA），提取 C2 配置线索。

## PoC

原文分析证据（非攻击 PoC）：

```asm
; PEB 与模块遍历（x64）
mov rdx, qword ptr gs:[rdx+60]   ; PEB
mov rdx, qword ptr ds:[rdx+18]   ; PEB_LDR_DATA
mov rdx, qword ptr ds:[rdx+20]   ; InMemoryOrderModuleList
mov rsi, qword ptr ds:[rdx+50]   ; BaseDllName.Buffer
movzx rcx, word ptr ds:[rdx+4A]  ; BaseDllName.Length
...
ror r9d, 0D                      ; ROR13 模块名哈希
add r9d, eax
```

```text
# 解析出的 API 哈希表（原文）
0x0726774C LoadLibraryA
0xA779563A InternetOpenA
0xC69F8957 InternetConnectA
0x3B2E55EB HttpOpenRequestA
0x7B18062D HttpSendRequestA
0xE553A458 VirtualAlloc
0xE2899612 InternetReadFile

# DecryptAndExecShellcode_401595 关键逻辑
v6 = VirtualAlloc(0, size, 0x3000, 4);        // RW
v6[i] = src[i] ^ key[i & 3];                  // 4 字节循环 XOR
VirtualProtect(v6, size, 0x20, &old);         // RX
CreateThread(0, 0, (LPTHREAD_START_ROUTINE)v6, 0, 0, 0);

# 调试观察：
# 管道名 \\.\pipe\MSSE-3410-server
# 明文 shellcode 起始地址在 CreateThread 参数（R9）中，如 0xA0000
# wininet 调用参数：InternetConnectA 主机 192.168.206.129、HttpOpenRequestA URI /FMAu、
# UA "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)"
```

C 重写等价 shellcode 的完整代码（PEB/EAT + ROR13 + wininet + AlignRSP + VS 编译选项）见 [[pentest-c2-pic-shellcode-text-peb-eat-http-loader]]。

## 变体与关联

- **PIC shellcode 开发**：用 C 重写同样逻辑并抽取 `.text`，见 [[pentest-c2-pic-shellcode-text-peb-eat-http-loader]]。
- **ROR13 API 哈希定位**：裸 shellcode 中 `PUSH hash + CALL reg` 的识别方法，见 [[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]。
- **Artifact Kit 管道特征**：`MSSE-%d-server`/`netSvc` 字符串与去特征改写，见 [[pentest-c2-cs-artifact-kit-pipe-string-evasion]]。
- **其它 stager 逆向**：msfvenom reverse_tcp DLL stager 的挂起进程/上下文注入，见 [[code-analysis-reverse-windows-msfvenom-reverse-tcp-dll-stager]]。
- **beacon 后续**：反射式 DLL 注入与 beacon 配置解析不在本文范围，可参考 `pentest/c2` 下 Cobalt Strike 相关卡。

## 检测与防御

- **主机检测**：监控命名管道创建（`\\.\pipe\MSSE-*`、`netSvc*`、随机前缀）；监控非浏览器进程从 wininet 发起外联、`VirtualAlloc` RWX 后执行、线程内自解析 API（PEB 读取）等行为。
- **静态/YARA**：`MSSE-%d-server`、`beacon_loader_x64`、ROR13 常量表与 wininet API 组合可作为规则特征（参考 Elastic CS 规则）。
- **流量检测**：CS HTTP stager 的 URI 常满足 checksum8（92/93），配合默认 UA/响应头特征；JA3/JA3s 与 beacon 配置提取工具可辅助。
- **防御**：禁止不必要的 wininet 出站、限制命名管道 ACL、EDR 拦截 RWX 内存执行与未签名 PE 的 stager 行为；对 CS 老版本 TeamServer 做资产排查。
