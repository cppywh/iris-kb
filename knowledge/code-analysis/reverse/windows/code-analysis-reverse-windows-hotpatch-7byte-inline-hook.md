---
id: code-analysis-reverse-windows-hotpatch-7byte-inline-hook
title: 7 字节热补丁钩取（hotpatch）：函数前 5 字节 CC 填充写 E9 长跳、函数头 mov edi,edi 改 EB F9 短跳回跳，调用原函数从 +2 进入无需脱钩
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: hotpatch-7byte-cc-padding-short-jump-inline-hook
aliases:
- 热补丁钩取
- hotpatch hook
- 7 字节钩取
- EB F9 短跳
- mov edi,edi 补丁
- 免脱钩 inline hook
tags:
- windows
- hook
- inline-hook
- hotpatch
- patch
- reverse-engineering
- x86
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V785
  verified_at: '2026-11-14T21:59:00+08:00'
  notes: 已对照原文与图01/02核对：函数前5字节CC填充写E9 rel32（rel32=hook-func，因指令起点在func-5）、入口8BFF(mov edi,edi)改EB F9短跳-7回func-5、钩子内以func+2调用原函数免脱钩、卸载写回90*5+8BFF，均与原文stealth3.dll源码一致；图01/02的RtlReleasePath/RtlReleaseSRWLockExclusive 5*CC+8BFF前缀与原文描述一致。未编译复现。
---

## 一句话结论

Windows 为在线热补丁在很多导出函数入口预留了固定 7 字节：函数地址前 5 个 `0xCC`（int3 填充）+ 入口处 2 字节 `mov edi,edi`（`8B FF`，语义为空）。7 字节钩取就是利用这 7 字节——把前 5 字节 `CC` 区写成 `E9 rel32` 长跳指向钩子，再把入口 `mov edi,edi` 改成 `EB F9`（短跳 -7，即跳回函数前 5 字节处），执行任何对该函数的调用时先经 `EB F9` 退回填充区、再经 `E9` 进入钩子。由于函数真正的主体（`+2` 起）一个字节都没动，钩子里要调用原函数时直接 `函数地址 + 2` 即可，**无需先脱钩再挂钩**。

## 原理

- **热补丁预留布局**：x86 Windows 的 `kernel32`/`ntdll` 等模块里，许多导出函数在入口前有 5 字节 `0xCC`（`int3`）对齐填充，入口第一条指令是 `mov edi,edi`（`8B FF`，2 字节 no-op）。这是微软为“运行中打补丁”预留的原子替换区：`int3` 区用于放跳转、`mov edi,edi` 用于放短跳，避免多线程下直接改写非原子长度的指令。汇编视图见原文图 01/02（`RtlReleasePath`、`RtlReleaseSRWLockExclusive` 入口前 5 个 `CC` + `8BFF`）。
- **短跳 `EB F9`**：`EB` 是 rel8 短跳（范围 -128..127），操作数 `F9` = -7。入口处执行完这 2 字节指令后 EIP 已到 `func+2`，加上 -7 正好回到 `func-5`，即 5 字节 `CC` 填充区的起点。
- **长跳 `E9 rel32`**：在 `func-5` 处写 `E9 rel32`。跳转指令起始地址是 `func-5`（不是 `func`），所以 `rel32 = 钩子地址 - (func-5) - 5 = 钩子地址 - func`。这是与 5 字节钩取公式 `rel32 = 目标 - func - 5` 唯一的差别，原文代码里就体现为 `dwAddress = (DWORD)prNew - (DWORD)pFunc`（没有 -5）。
- **调用原函数免脱钩**：函数入口只被改了 2 字节 `mov edi,edi`（本来是 no-op，改成短跳），函数主体从 `func+2` 开始完好无损。钩子内直接 `GetProcAddress` 取地址后 `+2` 再按原签名调用，就执行原逻辑；不存在 5 字节钩取那种“原入口指令被覆盖、必须先 memcpy 恢复否则递归”的问题。
- **执行流**：调用方 `call func` → `func` 处 `EB F9` → `func-5` 处 `E9 rel32` → 钩子；钩子处理完调用 `func+2` 走原函数，原函数正常 `ret` 回调用方。
- **适用面**：只对**带热补丁前缀**的函数成立。`kernel32` 的大量导出满足；`ntdll` 的原生 API/系统调用 stub 通常以 `4C 8B D1 B8 ...` 之类开头，没有 `CC` 前缀，只能用 5 字节或其他钩取方式——原文因此对 `ZwQuerySystemInformation` 用 5 字节、对 `CreateProcessA/W` 用 7 字节。
- **卸载**：把 `func-5..func+1` 共 7 字节恢复为 `90 90 90 90 90 8B FF`（原文用 5 个 `0x90` + `8B FF`；若原本就是 `CC` 也可原样写回）。判断是否已挂钩：入口首字节是否为 `0xEB`。

## 触发条件

- 目标是 Windows PE（x86 原文实测；x64 只要目标函数存在同样的 `CC*5 + 8B FF` 热补丁前缀，同样成立，`E9` 的 ±2GB 可达性限制照旧）。
- 目标函数入口 2 字节为 `mov edi,edi`（`8B FF`）且前 5 字节为可写的 `0xCC` 填充区；调用方已加载模块、函数地址可 `GetProcAddress`。
- 能 `VirtualProtect(func-5, 7, PAGE_EXECUTE_READWRITE)` 改代码页属性，目标进程无 ACG/代码完整性强制。
- 钩子函数地址与 `func` 距离在 `E9 rel32` 的 ±2GB 内。
- 多线程环境应暂停其他线程/加锁后再写这 7 字节；原文未处理该竞态。

## 利用步骤

1. `GetProcAddress` 取目标函数地址 `func`（先确认 `func[0]==0x8B && func[1]==0xFF`、`func-5..func-1` 为 `0xCC`）。
2. `VirtualProtect(func-5, 7, PAGE_EXECUTE_READWRITE, &old)`，备份这 7 字节。
3. 在 `func-5` 处写 `E9` + `(钩子地址 - func)` 的 4 字节小端值。
4. 在 `func` 处写 `EB F9`（短跳回 `func-5`）。
5. 恢复页属性。此后所有 `call func` 都进入钩子。
6. 钩子内调用原函数：`((原函数类型)(func + 2))(...)`，跳过被改写的 2 字节。
7. 卸载：`VirtualProtect` 后写回备份的 7 字节（或 `90*5 + 8B FF`）。

## PoC

```c
#include <windows.h>

typedef BOOL (WINAPI *PFN_CreateProcessA)(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

static PBYTE g_func = NULL;
static BYTE  g_old[7];

BOOL HookHotpatch(LPCSTR dll, LPCSTR name, PROC hookFn) {
    g_func = (PBYTE)GetProcAddress(GetModuleHandleA(dll), name);
    if (!g_func || g_func[0] == 0xEB) return FALSE;     // 已挂钩
    if (g_func[0] != 0x8B || g_func[1] != 0xFF) return FALSE; // 无 mov edi,edi 前缀

    DWORD old;
    VirtualProtect(g_func - 5, 7, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_old, g_func - 5, 7);                       // 备份 CC*5 + 8B FF

    BYTE jmp[5] = {0xE9, 0, 0, 0, 0};
    DWORD rel = (DWORD)hookFn - (DWORD)g_func;          // 指令起点在 func-5：rel = hook-(func-5)-5
    memcpy(jmp + 1, &rel, 4);
    memcpy(g_func - 5, jmp, 5);                         // func-5: E9 -> hook
    g_func[0] = 0xEB; g_func[1] = 0xF9;                 // func: jmp -7 -> func-5

    VirtualProtect(g_func - 5, 7, old, &old);
    return TRUE;
}

void UnhookHotpatch(void) {
    static const BYTE orig[7] = {0x90,0x90,0x90,0x90,0x90,0x8B,0xFF};
    DWORD old;
    VirtualProtect(g_func - 5, 7, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_func - 5, orig, 7);                        // 恢复空指令 + mov edi,edi
    VirtualProtect(g_func - 5, 7, old, &old);
}

BOOL WINAPI NewCreateProcessA(
    LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd,
    LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    // 热补丁方式：不脱钩，直接跳过 2 字节短跳调用原函数
    BOOL ok = ((PFN_CreateProcessA)(g_func + 2))(
        app, cmd, pa, ta, inherit, flags, env, cwd, si, pi);
    if (ok) { /* 对新进程 pi->hProcess 做后续处理 */ }
    return ok;
}

// 安装：HookHotpatch("kernel32.dll", "CreateProcessA", (PROC)NewCreateProcessA);
```

预期：`call CreateProcessA` 先进入 `NewCreateProcessA`，其中 `g_func+2` 调用原函数；`UnhookHotpatch` 后行为完全恢复。

## 变体与关联

- **与 5 字节 `E9` 钩取对比**：5 字节方案直接覆盖函数入口第一条指令及其后的若干字节，钩子内必须先恢复原字节再调用原函数（否则递归），且要处理指令边界、多字节指令被截断问题；7 字节方案用函数前填充区放长跳，入口只放 2 字节原子短跳，调用原函数只需 `+2`，实现更简单、运行时更不易出错，但前提是目标函数有热补丁前缀。见 [[code-analysis-reverse-windows-x86-inline-hook-packet-intercept]]、[[code-analysis-reverse-windows-x64-e9-thunk-inline-hook-restore-call]]。
- **跨 ±2GB 变体**：先 `func-5` 处 `E9` 跳到就近 trampoline，trampoline 内再用绝对跳转去远处钩子；或直接放弃热补丁、改用函数入口绝对跳转（[[code-analysis-reverse-windows-absolute-jump-inline-hook-detour]]）。
- **x64 注意**：`EB F9` 与 `E9 rel32` 编码在 x64 相同，热补丁前缀在部分 x64 系统 DLL 中仍存在；但 `rel32` 仍是 ±2GB，且若函数入口是 `mov edi,edi` 被编译器优化掉/替换（如 `endbr64`）则不可用，使用前必须现场核对字节。
- **实战用途**：原文用它对 `CreateProcessA/W` 做全局钩取（[[code-analysis-reverse-windows-createprocess-hook-child-process-injection]]），实现新进程自动注入；同样的“改 7 字节、从 +2 调原函数”可用于任何带前缀的 API 拦截（文件/注册表/网络 API），也是恶意软件 hooks 与合法热补丁工具共用的机制。
- **检测视角**：热补丁机制本身是微软官方设计，但被滥用后函数前填充区不再是 `CC`、入口首字节变成 `EB`，且目标 `E9` 落在非模块映射区时可判定为恶意钩取。

## 检测与防御

- **字节比对**：检查导出函数入口是否为 `EB xx`、入口前 5 字节是否为 `E9`，与磁盘映像比较（`CC CC CC CC CC 8B FF` 是正常态）；重点扫描 `kernel32`/`ntdll`/`user32` 中高频 API（`CreateProcess*`、`LoadLibrary*`、文件/注册表 API）。
- **内存与页属性**：函数代码页出现 `PAGE_EXECUTE_READWRITE`、`VirtualProtect` 对 `.text` 频繁改权限；跳转目标落在匿名可执行内存或非模块区间。
- **调用链验证**：用未受污染的系统副本（KnownDlls、干净进程）作对照；或直接系统调用绕过被 hook 的用户态入口。
- **缓解**：ACG/CIG/CFG/CET、PPL 保护关键进程、HVCI；EDR 对 API 入口 patch 与跨进程 `CreateRemoteThread` 联合检测；关键校验逻辑放到内核/服务端。
