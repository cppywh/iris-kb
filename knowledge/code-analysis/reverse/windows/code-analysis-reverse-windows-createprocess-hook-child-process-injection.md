---
id: code-analysis-reverse-windows-createprocess-hook-child-process-injection
title: 钩取 kernel32!CreateProcessA/W 实现新进程自动注入：进程创建后立即对 hProcess 注入 DLL，使钩子/DLL 随进程树传播
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: createprocess-api-hook-child-process-dll-injection
aliases:
- 全局钩取
- 全局注入
- CreateProcess hook
- 新进程自动注入
- 进程树注入传播
- 进程创建钩取
tags:
- windows
- hook
- inline-hook
- dll-injection
- createprocess
- process-tree
- rootkit
- user-mode
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V785
  verified_at: '2026-11-14T21:59:10+08:00'
  notes: 已对照原文与图07-10核对：同时钩取CreateProcessA/W（A版转宽字符走W故两版都钩）、成功后对lpProcessInformation->hProcess远程LoadLibraryW注入、被注入DLL在DllMain递归安装同一钩子实现进程树传播、5字节版先unhook调原函数再rehook防递归、HideProc2.exe自排除、stealth3热补丁版+2调原函数，均与原文源码一致；图07的556(smss)注入失败、图09 show时Dll no found/Eject failed属已退出或未加载DLL进程，与原文说明一致。未编译复现。
---

## 一句话结论

一次性把 DLL 注入“当前所有进程”只能管到注入那一刻：之后新启动的进程（例如新开的 Process Explorer/任务管理器）没有钩子，隐藏/拦截效果立即失效。解决办法是再钩住 `kernel32!CreateProcessA` 和 `CreateProcessW`（A/W 两个版本都要）：每次调用先脱钩调用原函数创建进程，成功后用返回的 `PROCESS_INFORMATION.hProcess` 做远程线程 DLL 注入（`VirtualAllocEx`+`WriteProcessMemory`+`CreateRemoteThread(LoadLibraryW)`），再重新挂钩。被注入的 DLL 在新进程里同样安装这套 CreateProcess 钩子，于是注入沿进程树自动传播，父进程创建的任何后代进程都会带上 DLL。

## 原理

- **进程创建的必经之路**：用户态创建进程最终都要经过 `CreateProcessA` 或 `CreateProcessW`（内部转到 `CreateProcessInternalW`，Vista 之后再到 `NtCreateUserProcess`）。钩住这两个公开 API 的入口，就能在每次成功创建进程后拿到 `PROCESS_INFORMATION`，其中 `hProcess` 是带 `PROCESS_ALL_ACCESS` 的新进程句柄，可直接用于远程注入。
- **A/W 必须都钩**：程序可能调用任一版本；`CreateProcessA` 通常在内部把参数转成宽字符再走 W 版本，但调用方直接调用的是 A 的入口。只钩 W 会让所有走 A 的进程创建漏掉；只钩 A 会漏掉走 W 的（现代程序绝大多数走 W）。原文对两个入口分别下钩。
- **注入原语**：`VirtualAllocEx(hProcess, ..., MEM_COMMIT, PAGE_READWRITE)` 分配参数内存 → `WriteProcessMemory` 写入 DLL 全路径 → `CreateRemoteThread` 以 `kernel32!LoadLibraryW` 为线程入口、参数为路径指针 → `WaitForSingleObject` 等加载完成 → `VirtualFreeEx` 释放参数。卸载时同样远程调用 `FreeLibrary`（参数换成模块基址，基址可通过 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)`+`Module32First/Next` 找到）。
- **为什么能在任意时刻注入**：`CreateProcess` 返回时新进程可能已经跑起来（未被 `CREATE_SUSPENDED` 挂起），但 `OpenProcess`/远程线程对运行中的进程同样有效；若父进程用了 `CREATE_SUSPENDED`，注入的 `LoadLibraryW` 远程线程会在主线程恢复后才执行，DLL 仍然能加载（只是延后）。
- **传播性/自举**：注入进新进程的 DLL 在 `DllMain(DLL_PROCESS_ATTACH)` 里安装同样的 `CreateProcessA/W` 钩子，因此它创建的子进程也会被注入，形成沿进程树的“自我复制”式传播——这就是“全局钩取”。原文的 stealth2.dll/stealth3.dll 靠它让新开的 Process Explorer 也看不到被隐藏的 notepad.exe。
- **递归与自注入防护**：钩子函数内调用的 `CreateProcess` 原函数本身不能再被自己的钩子截获（否则无限递归）。5 字节钩取方案的处理是“先 `unhook_code` 恢复原字节 → 调用原函数 → 注入子进程 → `hook_code` 重新挂钩”；热补丁方案（7 字节）则直接 `pFunc+2` 跳过短跳调用原函数，无需脱钩重挂钩。注入器进程自身要在 `DllMain` 里按进程名排除（否则它创建的每个辅助进程都会被注入，甚至注入器自己）。注入时还要避免把 DLL 注入到注入器本身。
- **为什不用更底层的 API**：原文提到 `CreateProcess` 内部最终会走到未文档化的 `ntdll!ZwResumeThread`（NTDLL 内部调用 `NtResumeThread`），钩它理论上覆盖面更广，但该 API 未公开、随 Windows 版本可能变化，因此选择公开稳定的 `CreateProcessA/W`。
- **实测现象与代价**：原文在 XP 上向 system32 放入 stealth2.dll 后执行注入，新开多个 Process Explorer 均看不到 notepad.exe；打开过程变慢（钩取了进程创建路径、存在线程优先级问题）；`show` 卸载时部分进程报 `Dll no found`/`Eject failed`（已退出或未成功加载 DLL 的进程），但不影响其余进程恢复。

## 触发条件

- 有权限向目标进程注入：管理员/`SeDebugPrivilege`，能 `OpenProcess(PROCESS_ALL_ACCESS)` 并创建远程线程。
- 注入 DLL 与目标进程位数一致（32 位 DLL 只能注入 32 位进程，64 位同理；32 位注入器无法向 64 位进程做 `CreateRemoteThread+LoadLibraryW`）。
- 注入 DLL 路径对目标进程可见可读（原文把 DLL 放 `C:\WINDOWS\system32`，避免某些进程路径解析问题）。
- `kernel32` 代码页可写（`VirtualProtect` 成功），目标进程未启用 ACG/CIG 等阻止代码页改写的缓解。
- 目标是普通用户进程；受保护进程（PPL/系统关键进程）注入会失败，需接受部分失败。
- 钩子函数与 `CreateProcessA/W` 地址距离在 `E9 rel32` ±2GB 内（同进程注入 DLL 通常满足）。

## 利用步骤

1. 编写注入 DLL：`DllMain` 中安装 `CreateProcessA`/`CreateProcessW` 钩子（5 字节 `E9` 或 7 字节热补丁均可），并实现 `InjectDll(hProcess, dllPath)`。
2. 钩子函数（以 A 版为例）：`unhook CreateProcessA` → 调用原函数 → 若成功则 `InjectDll(lpProcessInformation->hProcess, 本 DLL 路径)` → `rehook` → 返回原结果；W 版同样处理。
3. 用初始注入器（`CreateToolhelp32Snapshot` 枚举 + 远程线程 `LoadLibraryW`）把 DLL 注入现有目标进程（原文对 PID≥100 的进程全量注入）。
4. 验证传播：新开一个枚举工具（Process Explorer/任务管理器），其进程创建时被钩住并注入 DLL，因此新工具也看不到被隐藏进程；父进程再创建子进程，子进程同样被注入。
5. 卸载：对存活进程远程 `FreeLibrary`；已退出/未加载的进程忽略报错。

## PoC

DLL 核心（精简；`Hook`/`Unhook` 为 5 字节 `E9` 实现，可换成热补丁版）：

```c
#include <windows.h>

typedef BOOL (WINAPI *PFN_CreateProcessA)(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

static BYTE  g_orgCPA[5];
static WCHAR g_dllPath[MAX_PATH];          // 本 DLL 的完整路径（DllMain 里 GetModuleFileNameW 取得）
static void Hook(LPCSTR dll, LPCSTR fn, PROC hookFn, PBYTE orig);
static void Unhook(LPCSTR dll, LPCSTR fn, PBYTE orig);

static void InjectDll(HANDLE hProcess, LPCWSTR dllPath) {
    SIZE_T size = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID remote = VirtualAllocEx(hProcess, NULL, size, MEM_COMMIT, PAGE_READWRITE);
    if (!remote) return;
    WriteProcessMemory(hProcess, remote, dllPath, size, NULL);
    HANDLE th = CreateRemoteThread(hProcess, NULL, 0,
        (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"),
        remote, 0, NULL);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
}

static BOOL WINAPI NewCreateProcessA(
    LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd,
    LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    Unhook("kernel32.dll", "CreateProcessA", g_orgCPA);          // 先脱钩防递归
    BOOL ok = ((PFN_CreateProcessA)GetProcAddress(
                  GetModuleHandleA("kernel32.dll"), "CreateProcessA"))(
                  app, cmd, pa, ta, inherit, flags, env, cwd, si, pi);
    if (ok && pi && pi->hProcess) {
        InjectDll(pi->hProcess, g_dllPath);                       // 对新进程注入本 DLL
    }
    Hook("kernel32.dll", "CreateProcessA", (PROC)NewCreateProcessA, g_orgCPA); // 重新挂钩
    return ok;
}

// NewCreateProcessW 与 A 版结构完全相同，只是签名/函数名换成 W；
// DllMain(DLL_PROCESS_ATTACH)：记录 g_dllPath 并同时安装 A、W 两个钩子。
// 初始注入器：对现有进程逐个 InjectDll(OpenProcess(PROCESS_ALL_ACCESS, pid), dllPath)。
```

原文的实测组合（XP）：`HideProc.exe hide notepad.exe c:/HideProc/stealth.dll` 隐藏当前可见进程；改用 stealth2.dll（含 CreateProcess 钩取）后再开多个 Process Explorer，新窗口同样看不到 notepad.exe；`HideProc2.exe show stealth2.dll` 卸载后恢复可见。部分系统进程（如 smss.exe/556 号进程）注入失败属预期。

## 变体与关联

- **钩取方式变体**：5 字节 `E9` + 脱钩/重挂钩（stealth2.dll）；7 字节热补丁 + `func+2` 免脱钩调用（stealth3.dll，见 [[code-analysis-reverse-windows-hotpatch-7byte-inline-hook]]）。
- **更底层钩点**：`CreateProcessInternalW`（未导出，需特征定位）、`ntdll!NtCreateUserProcess`/`NtResumeThread`（未文档化、版本相关）；内核侧可用 `PsSetCreateProcessNotifyRoutineEx` 回调监控进程创建（[[code-analysis-reverse-windows-process-notify-callback-analysis]]），但那是“检测”而非“注入”。
- **与本卡机制相近的持久化/传播手法**：AppInit_DLLs、IFEO、`Userinit`、计划任务等系统级自动加载点不需要钩子但可见性高；`CreateProcess` 钩取属于“进程内、随进程树传播”的注入，父进程树断掉即停止传播。
- **检测视角**：`CreateProcessInternalW` 断点是逆向分析中捕获子进程创建的常用手段（[[code-analysis-reverse-windows-com-activation-child-process-createprocessinternalw-capture]]），攻防两侧看的是同一个函数。
- **与进程隐藏配合**：本卡是“全局钩取”的通用注入机制；原文用它让用户态进程隐藏（[[code-analysis-reverse-windows-zwquerysysteminformation-process-hide]]）对新启动的枚举工具持续生效。

## 检测与防御

- **API 完整性**：检查 `kernel32!CreateProcessA/W` 入口是否被改为 `E9`（或热补丁 `EB`），与磁盘副本比对；`kernel32` 代码页出现 RWX/私有可执行页；`VirtualProtect` 对 `.text` 改权限。
- **进程创建与镜像加载监控**：ETW `Microsoft-Windows-Kernel-Process`、`PsSetCreateProcessNotifyRoutineEx`、`PsSetLoadImageNotifyRoutine` 观察“新进程立即加载非常规路径 DLL”；EDR 对 `CreateRemoteThread` 远程 `LoadLibraryW` 注入链（`VirtualAllocEx`→`WriteProcessMemory`→`CreateRemoteThread`）做关联告警。
- **模块审计**：枚举进程模块，发现同一非系统 DLL 出现在大量无关进程；检查模块文件名/路径/签名；对“每个新进程都被注入同一 DLL”的模式重点告警。
- **缓解**：受保护进程（PPL）、ACG/CIG/CFG、HVCI 阻止代码页改写与无签名 DLL 注入；应用白名单限制可加载模块路径；关键进程禁用第三方 DLL 注入。
- **响应**：定位注入源进程（通常是首个携带该 DLL 的父进程），dump 内存与模块列表，重启进程树清除钩子；持久化入口另行排查（服务/启动项/计划任务）。
