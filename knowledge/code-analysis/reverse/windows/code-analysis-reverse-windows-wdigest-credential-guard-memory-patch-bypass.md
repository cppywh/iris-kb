---
id: code-analysis-reverse-windows-wdigest-credential-guard-memory-patch-bypass
title: 内存补丁绕过 Credential Guard：改写 lsass 内 wdigest!g_IsCredGuardEnabled 与 g_fParameter_UseLogonCredential 恢复明文缓存
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: credential-guard-wdigest-memory-patch-bypass
aliases:
- BypassCredGuard
- CG WDigest 内存补丁绕过
- g_IsCredGuardEnabled 改写
- g_fParameter_UseLogonCredential 改写
- wdigest 明文缓存强制恢复
- lsass 全局变量补丁
tags:
- windows
- credential-guard
- wdigest
- lsass
- mimikatz
- credential-access
- defense-evasion
- memory-patching
- pattern-scanning
- reverse-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V779
  verified_at: '2026-11-14T19:39:30+08:00'
  notes: 已读全部 25 张图核对：SpAcceptCredentials 断点处 r8 参数为明文用户名/主机/口令、kuhl_m_sekurlsa_nt6.c 密钥 pattern、注册表默认无 UseLogonCredential、kd dd/ed 改 g_fParameter_UseLogonCredential、SpAcceptCredentials 的 !g_fParameter_UseLogonCredential||g_IsCredGuardEnabled 判定、AdjustTokenPrivileges/NtQueryInformationProcess/PEB 遍历代码、BypassCredGuard 运行输出与 mimikatz wdigest 明文均与卡一致；已修正 PoC 变量名笔误。未验证点：原文 KD 演示环境 CG 未启用且 g_IsCredGuardEnabled 补丁前后均为 0，未直接演示“CG 已开启”场景（卡已标 medium 并在边界注明）；未实际复现；无受影响版本声明；无 sources/source_url。
---

## 一句话结论

在启用了 Credential Guard 的 Windows 上，拥有管理员权限的攻击者可遍历 lsass 的 PEB 找到 wdigest.dll 基址，用版本相关特征码定位 `g_fParameter_UseLogonCredential` 与 `g_IsCredGuardEnabled` 两个全局 DWORD，经 WriteProcessMemory 分别写入 1 和 0，使 wdigest 重新走 `LogSessHandlerPasswdSet` 以明文缓存凭据，随后触发一次登录并用 Mimikatz `sekurlsa::wdigest` 从 LSASS 内存中读出明文口令。

## 原理

- **Credential Guard 拦截了什么**：CG 开启后，Mimikatz `sekurlsa::logonpasswords` 从 LSASS 拿到的 wdigest/kerberos 口令字段为 `(null)`，NTLM 等机密被移入 VBS 隔离的 LSAIso。CG 并没有让 LSASS 内的 wdigest.dll 消失，而是让 wdigest 主动不再缓存明文。
- **WDigest 缓存判定点**：用户输入凭据时 LSA 调用 `wdigest!SpAcceptCredentials`，明文口令经 lsasrv 的 `LsaProtectMemory` → `LsaEncryptMemory` → `BCryptEncrypt`（3DES/AES，密钥来自 `LsaInitializeProtectedMemory` 生成的 `h3DesKey`/`hAesKey`/`InitializationVector`）加密后挂入 `l_LogSessList`。但 `SpAcceptCredentials` 内先判断两个全局变量：`if (!*g_fParameter_UseLogonCredential || g_IsCredGuardEnabled)` 为真时走 `LogSessHandlerNoPasswordInsert`（不保存口令），为假时才走 `LogSessHandlerPasswdSet`（保存加密口令）。
- **为什么改内存就能绕过**：`g_fParameter_UseLogonCredential` 与 `g_IsCredGuardEnabled` 都是 wdigest.dll 模块内可写的全局 DWORD。注册表 `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` 只影响前者（`wdigest!SpInitialize` 用 `RegQueryValueExW` 读入），且需要新登录或重启；直接改写内存可同时清掉 `g_IsCredGuardEnabled`，立即解除 CG 对 wdigest 的拦截。此后凭据仍用原密钥加密，Mimikatz 的密钥提取+解密链恢复有效，因此「绕过 CG」与「WDigest 解密」两段拼接即得到明文。
- **变量地址怎么来**：两个变量由 `SpAcceptCredentials` 中 `cmp cs:g_fParameter_UseLogonCredential` 之类的 RIP 相对指令引用。按系统 build 选定特征码在 wdigest.dll 镜像范围内搜索，匹配位置加上 off0/off1 偏移即指向 4 字节位移字段，目标地址 = 字段地址 + 4 + 位移值（`ReadProcessMemory` 读出位移后计算）。
- **模块基址怎么来**：`NtQueryInformationProcess(ProcessBasicInformation)` 取 lsass 的 PEB 地址，再读 `PEB->Ldr`（`PEB_LDR_DATA`），沿 `InLoadOrderModuleList` 遍历 `LDR_DATA_TABLE_ENTRY`，从 `DllBase`/`SizeOfImage`/`BaseDllName` 找到 wdigest.dll。
- **为何必须先有管理员**：打开 lsass 需要 `SeDebugPrivilege` 与 `PROCESS_ALL_ACCESS`；若 LSASS 以 PPL 运行（RunAsPPL/LSA 保护），该步骤直接失败，需要先做 PPL 绕过（本卡不展开）。

## 触发条件

- 攻击者已是本地管理员/SYSTEM，可启用 `SeDebugPrivilege`，并能以 `PROCESS_ALL_ACCESS` 打开 lsass.exe（未启用 PPL；启用 PPL 时需先绕过）。
- 目标启用了 Credential Guard——否则不需要本卡，直接改注册表 `UseLogonCredential=1` 即可恢复明文缓存。
- 目标系统 build 有可用的特征码与偏移（原文在 Win10 1909 18363.592 验证；不同 build 的 wdigest.dll 指令布局会变，需重新定位）。
- 补丁后必须再次产生一次凭据输入（`runas`、锁屏解锁、`mstsc` 使用保存凭据等），才会进入 `SpAcceptCredentials` 并缓存明文。
- EDR/杀软未阻断对 lsass 的跨进程读写。

## 利用步骤

1. `RtlGetNtVersionNumbers` 获取主/次版本与 build 号，选择对应特征码规则。
2. `OpenProcessToken` + `AdjustTokenPrivileges(SE_DEBUG_NAME)` 提升当前进程特权；按进程名找到 lsass.exe 的 PID，`OpenProcess(PROCESS_ALL_ACCESS)`。
3. `NtQueryInformationProcess(ProcessBasicInformation)` 取 PEB，遍历 `PEB->Ldr->InLoadOrderModuleList`，读各模块的 `DllBase`、`SizeOfImage`、`BaseDllName`，定位 wdigest.dll。
4. 在 wdigest.dll 镜像范围（DllBase ~ DllBase+SizeOfImage）内用 `MemorySearch` 匹配 build 对应特征码；对匹配位置按 off0/off1 读取 4 字节 RIP 相对位移，计算 `g_fParameter_UseLogonCredential` 与 `g_IsCredGuardEnabled` 的绝对地址。
5. `ReadProcessMemory` 记录原值（便于清理），`WriteProcessMemory` 将前者写为 DWORD 1、后者写为 DWORD 0。
6. 触发一次凭据输入：`runas /USER:<user> /netonly cmd.exe`（或锁屏后解锁）。
7. 运行 `mimikatz sekurlsa::wdigest`（或 `sekurlsa::logonpasswords`）确认 wdigest 条目出现明文 `Password`。
8. 清理：恢复两个全局变量的原值，或等待 lsass 重启（会强制注销）；删除工具与日志。

## PoC

最小骨架（结构体、特征码表与偏移需按目标 build 填充；原文 BypassCredGuard 工程的 g_References 表未完整给出）：

```c
// 1) 提权并打开 lsass
HANDLE hToken = NULL;
OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken);
EnableDebugPrivilege(hToken, SE_DEBUG_NAME);          // AdjustTokenPrivileges
HANDLE hLsass = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetProcessIdByName(L"lsass.exe"));

// 2) PEB 遍历取 wdigest.dll 的 DllBase/SizeOfImage
// NtQueryInformationProcess(hLsass, ProcessBasicInformation, &pbi, ...)
// ReadProcessMemory(hLsass, pbi.PebBaseAddress, &peb, sizeof(PEB), ...)
// 沿 peb.Ldr->InLoadOrderModuleList 逐个读 LDR_DATA_TABLE_ENTRY，
// 比对 BaseDllName 为 wdigest.dll 后取 DllBase/SizeOfImage

// 3) 特征码定位两个全局变量的地址（pattern 按 build 选择）
// match = MemorySearch(hLsass, wdigestBase, size, pattern, patternLen);
// LONG disp0 = *(LONG *)(match + off0);
// pUseLogonCredential = match + off0 + sizeof(LONG) + disp0;
// LONG disp1 = *(LONG *)(match + off1);
// pIsCredGuardEnabled = match + off1 + sizeof(LONG) + disp1;

DWORD one = 1, zero = 0;
WriteProcessMemory(hLsass, pUseLogonCredential, &one,  sizeof(DWORD), NULL);
WriteProcessMemory(hLsass, pIsCredGuardEnabled, &zero, sizeof(DWORD), NULL);
```

触发与取证：

```text
runas /USER:renyimen /netonly cmd.exe
mimikatz # privilege::debug
mimikatz # sekurlsa::wdigest        # Password 字段出现明文
```

内核调试器变体（不经过 usermode 工具）：

```text
1: kd> ed wdigest!g_fParameter_UseLogonCredential 1
1: kd> ed wdigest!g_IsCredGuardEnabled 0
```

注意：原文只给出 Mimikatz 侧旧签名（x64 Win6 的 `48 3b d9 74` 等）作为旁证；BypassCredGuard 的 g_References 具体字节需从目标 wdigest.dll 的 `cmp cs:g_fParameter_UseLogonCredential` 指令自行提取，照抄其他 build 的 pattern 会定位失败。

## 变体与关联

- **纯注册表变体**：只写 `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential=1` 不足以绕过 CG——`g_IsCredGuardEnabled` 仍为 1，`SpAcceptCredentials` 依旧走 NoPasswordInsert；且需要新登录/重启才生效。
- **内核调试变体**：`ed wdigest!g_fParameter_UseLogonCredential 1` + `ed wdigest!g_IsCredGuardEnabled 0` 可在 kd 下直接验证判定逻辑，等价于用户态 WriteProcessMemory。
- **关联**：[[code-analysis-reverse-windows-wdigest-logsesslist-key-decrypt-logoncredential]]（WDigest 的 `l_LogSessList` 遍历、`h3DesKey`/`hAesKey`/IV 提取与 `LsaEncryptMemory` 解密；该卡把 CG 绕过明确列为范围外，本卡补齐这一前置）。[[pentest-ad-credential-guard-bypass-custom-ssp-ap-plaintext]]（另一条 CG 绕过路线：自定义 SSP/AP 在 `SpAcceptCredentials` 抓明文，不依赖 LSASS 写权限，但依赖交互式登录与 SSP 加载）。[[pentest-privilege-escalation-byoad-magnet-ram-capture-physical-read-lsass-ppl-bypass]]（当 LSASS 受 PPL/VBS 保护导致 OpenProcess 失败时的前置绕过）。
- **边界**：若系统同时开启 RunAsPPL/LSA 保护，`OpenProcess(PROCESS_ALL_ACCESS)` 失败，本卡链在第一步即中断；EDR 对 lsass 的跨进程写监控也会直接告警。

## 检测与防御

- **阻断写原语**：启用 LSA 保护（RunAsPPL）/ Credential Guard 配套的 VBS 保护，使 lsass 句柄无法以 `PROCESS_VM_WRITE|PROCESS_VM_READ` 打开；限制本地管理员（分层管理），减少可获取 SeDebugPrivilege 的攻击面。
- **监控 lsass 访问**：Sysmon Event 10（ProcessAccess）中 lsass.exe 的 GrantedAccess 含 VM_WRITE/ALL_ACCESS 的可疑进程；EDR 对 `WriteProcessMemory` 写 lsass、mimikatz/sekurlsa 特征告警。
- **监控注册表**：`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` 的创建/修改。
- **检测行为链**：`runas`/解锁后短时间内 lsass 被读取；wdigest.dll 内存页出现异常私有/可写页（跨进程写导致）；异常进程调用 `NtQueryInformationProcess(ProcessBasicInformation)` 读取 lsass PEB。
- **认知**：CG 对「管理员已在机器上」的威胁模型有限；本卡利用的是 wdigest 的明文缓存开关仍在用户态可写内存中，防御重点在阻断对 lsass 的写句柄而非仅依赖 CG 开关。
