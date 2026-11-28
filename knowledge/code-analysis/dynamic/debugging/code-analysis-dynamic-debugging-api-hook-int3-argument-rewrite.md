---
id: code-analysis-dynamic-debugging-api-hook-int3-argument-rewrite
title: 调试法 API 钩取：自写调试器在 API 入口写 INT3，断点处读改栈参数并回拨 EIP 重新执行（WriteFile 篡改案例）
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: debugger-api-hook-int3-argument-rewrite
aliases:
- 调试法 API 钩取
- dbgHook
- DebugActiveProcess 钩取 API
- WaitForDebugEvent API Hook
- INT3 API 断点改参数
- WriteFile 参数篡改
tags:
- windows
- debugging
- api-hooking
- int3
- debug-event
- writefile
- context
- x86
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-15'
verification:
  verified_by: verifier-V792
  verified_at: '2026-11-15T00:19:06+08:00'
  notes: '已对照原文全文与4张图核对：dbgHook.exe <pid>（图01）、记事本小写输入（图02）、控制台 string after changing: YOUNGMITH/HELLO WORLD!!!（图03）、保存后文件变大写（图04）均一致；DebugActiveProcess/WaitForDebugEvent/CREATE_PROCESS_DEBUG_EVENT 挂钩、EXCEPTION_BREAKPOINT 命中后恢复字节+GetThreadContext 读 ESP+8/ESP+C 参数、改缓冲区、回拨 Eip、ContinueDebugEvent+Sleep(0)、重新写 0xCC，以及 XP 32 位环境与『Win10 有权限问题』均与原文一致；x86 stdcall 栈布局与 INT3 后 Eip+1 的解释正确。dedup：最近候选 code-analysis-dynamic-debugging-software-breakpoint-int3-byte-patch（cos 0.8932）只讲 CC 断点改写/恢复/单步机制，本卡为完整 API 钩取链（读改参数+EIP 重放+再挂钩），verdict new 成立；dup-scan 无涉及 pair。未验证点：未编译运行 dbgHook 复现；原文无版本/受影响软件，未设 affected_versions；frontmatter 无 sources/source_url。'
---

## 一句话结论

不注入 DLL、也不改 IAT，只用自己写的调试器就能钩取 API：`DebugActiveProcess` 附加目标进程后，在目标 API 入口首字节写入 `0xCC`；API 被调用时触发 `EXCEPTION_BREAKPOINT`，调试器从 `EXCEPTION_RECORD.ExceptionAddress` 确认命中，恢复原字节、用 `GetThreadContext` 取 `ESP` 读栈上参数、用 `ReadProcessMemory`/`WriteProcessMemory` 改写参数指向的缓冲区，再把 `Eip` 回拨到 API 起始地址、`ContinueDebugEvent(DBG_CONTINUE)` 让 API 带着修改后的参数重新执行一次，`Sleep(0)` 让被调试进程先跑完，最后重新写回 `0xCC` 保持钩子。原文用它把记事本 `WriteFile` 的写入内容全部改成大写。

## 原理

- **调试者拥有被调试者的全部权限**：`DebugActiveProcess(pid)` 附加后，调试器可以用 `ReadProcessMemory`/`WriteProcessMemory` 读写目标内存，用 `GetThreadContext`/`SetThreadContext` 读写目标线程寄存器。
- **调试事件循环**：`WaitForDebugEvent` 阻塞等待事件，`DEBUG_EVENT` 的 `dwDebugEventCode` 区分 `CREATE_PROCESS_DEBUG_EVENT`（首次附加时的进程创建事件，其 `u.CreateProcessInfo` 给出 `hProcess`/`hThread`）、`EXCEPTION_DEBUG_EVENT`（异常，含 `EXCEPTION_RECORD` 的 `ExceptionCode` 与 `ExceptionAddress`）与 `EXIT_PROCESS_DEBUG_EVENT`；处理后用 `ContinueDebugEvent` 放行。
- **INT3 是单字节的断点指令**：`0xCC` 只占一字节，写到 API 首字节不改变后续指令布局。API 被调用时 CPU 执行 `0xCC` 产生断点异常，此时调用者已经压好栈参数，栈现场完整保留。
- **x86 stdcall 栈参数布局**：`[ESP]` 为返回地址，`[ESP+4]` 为第一参数、`[ESP+8]` 第二参数、`[ESP+C]` 第三参数…… 原文钩 `WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, ...)` 时从 `ESP+8` 读 `lpBuffer`、从 `ESP+C` 读 `nNumberOfBytesToWrite`，再用这两个值读写目标缓冲区。
- **先脱钩再重放**：命中后必须先把原始字节写回，否则重新执行 API 时会在入口再次触发断点陷入死循环；执行 INT3 后 `Eip` 已指向「API+1」，还要把 `Eip` 设回 API 起始地址，API 才会从头完整执行。
- **Sleep(0) 的作用**：`ContinueDebugEvent` 后调用 `Sleep(0)` 让调试器线程主动放弃剩余时间片，被调试进程得以先执行完被放行的 API 调用；若调试器立即往下跑，会和 API 的执行产生竞态（原文实测会出现内存写入错误），后面的重新挂钩也会错位。
- **持续钩取**：API 执行完后再写回 `0xCC`，下一次调用继续被拦截，形成「命中-脱钩-改参数-重放-再挂钩」的循环。
- **平台边界**：原文在 Windows XP 32 位测试（Win10 下存在权限问题）；64 位下 `CONTEXT` 结构与调用约定（寄存器传参）完全不同，需要重写参数读取逻辑。

## 触发条件

- 攻击者/分析者能以调试权限附加目标进程（同一用户或具备 `SeDebugPrivilege`）；
- 目标未用反调试手段阻止被调试（如检查 `BeingDebugged`/调试端口）；
- 目标 API 地址处的代码页可写，或调试器可改变其保护属性；
- 32 位示例环境；64 位需按 ABI 重写取参逻辑。

## 利用步骤

1. 取得目标 PID（原文对记事本操作），运行自写调试器：`dbgHook.exe <pid>`。
2. `DebugActiveProcess(pid)` 附加，进入 `WaitForDebugEvent` 循环。
3. 在 `CREATE_PROCESS_DEBUG_EVENT` 中取 `kernel32!WriteFile` 地址，保存其首字节，写入 `0xCC`（完成挂钩）。注意原文假设调试器与目标进程中 kernel32 基址一致；更稳妥的做法是枚举目标进程模块取真实基址。
4. 目标调用 `WriteFile` 时触发 `EXCEPTION_BREAKPOINT`；用 `ExceptionAddress == WriteFile` 确认是本钩子命中。
5. 恢复原始字节；`GetThreadContext(CONTEXT_CONTROL)` 取 `ESP`，从 `ESP+8`/`ESP+C` 读出 `lpBuffer` 与长度。
6. `ReadProcessMemory` 读出原缓冲区内容，按需修改（原文把 ASCII 小写 `0x61-0x7A` 减 `0x20` 转大写），再 `WriteProcessMemory` 写回。
7. `ctx.Eip = WriteFile`（回拨到函数入口）；`SetThreadContext`；`ContinueDebugEvent(..., DBG_CONTINUE)`；`Sleep(0)` 让被调试进程先执行。
8. 重新向 `WriteFile` 首字节写入 `0xCC`，保持下一次调用继续被拦截。

## PoC

最小骨架（x86，省略错误处理；核心调用顺序与原文一致）：

```c
// 1) 附加与调试循环
DebugActiveProcess(pid);
while (WaitForDebugEvent(&de, INFINITE)) {
    if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
        hProc = de.u.CreateProcessInfo.hProcess;
        hThread = de.u.CreateProcessInfo.hThread;
        pWriteFile = GetProcAddress(GetModuleHandleA("kernel32.dll"), "WriteFile");
        ReadProcessMemory(hProc, pWriteFile, &orgByte, 1, NULL);
        WriteProcessMemory(hProc, pWriteFile, "\xCC", 1, NULL);      // 挂钩
    } else if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
               de.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT &&
               de.u.Exception.ExceptionRecord.ExceptionAddress == pWriteFile) {
        WriteProcessMemory(hProc, pWriteFile, &orgByte, 1, NULL);   // 脱钩
        CONTEXT ctx = {0}; ctx.ContextFlags = CONTEXT_CONTROL;
        GetThreadContext(hThread, &ctx);
        DWORD buf = 0, len = 0;
        ReadProcessMemory(hProc, (LPVOID)(ctx.Esp + 0x8), &buf, 4, NULL);   // 第二参数 lpBuffer
        ReadProcessMemory(hProc, (LPVOID)(ctx.Esp + 0xC), &len, 4, NULL);   // 第三参数 长度
        BYTE *tmp = malloc(len); ReadProcessMemory(hProc, (LPVOID)buf, tmp, len, NULL);
        for (DWORD i = 0; i < len; i++) if (tmp[i] >= 0x61 && tmp[i] <= 0x7A) tmp[i] -= 0x20;
        WriteProcessMemory(hProc, (LPVOID)buf, tmp, len, NULL);     // 篡改参数指向的数据
        free(tmp);
        ctx.Eip = (DWORD)pWriteFile; SetThreadContext(hThread, &ctx); // 回拨重放
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
        Sleep(0);                                                   // 让被调试者先执行
        WriteProcessMemory(hProc, pWriteFile, "\xCC", 1, NULL);     // 重新挂钩
        continue;
    }
    ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
}
```

原文实测：记事本保存前内容为小写 `youngminth / hello world!!!`，控制台打印 `string after changing: YOUNGMITH / HELLO WORLD!!!`，保存后的文件内容变为大写。

## 变体与关联

- **与软件断点卡的边界**：软件断点卡讲的是 `0xCC` 改写、命中恢复、单步后再回写这一断点机制本身；本卡把断点当作钩子入口，额外完成「读栈参数 → 改参数指向的数据 → 回拨 EIP 重放 → 重新挂钩」的完整拦截链。
- **与 IAT/Inline Hook 的边界**：IAT Hook 修改导入表指针、Inline Hook 在函数体写跳转，二者都要在目标进程内落地代码或改内存；调试法不注入、不改函数体其余部分，但依赖调试权限，且每次调用都要停下进程处理，性能与隐蔽性差异明显。
- **与 VEH 隐形断点卡的边界**：VEH 在目标进程内注册异常处理、自己消费 INT3；调试法由外部调试器通过调试事件消费，目标无需执行任何代码。
- **64 位适配**：x64 前四个参数走 `RCX/RDX/R8/R9`，`CONTEXT` 用 `Rip/Rsp`，需按 ABI 读取寄存器参数；原文仅 32 位。
- **其他用途**：同样思路可拦截 `RegQueryValue`、`CreateFile`、网络发送等 API 篡改返回值/参数，用于破解、协议改写或数据篡改。

## 检测与防御

- **反调试**：目标可检测 `BeingDebugged`（PEB）、`NtQueryInformationProcess(ProcessDebugPort)`、调试对象句柄等；被调试时拒绝敏感操作。
- **完整性校验**：对关键 API 代码页做校验（首字节 `0xCC`、代码段哈希）可发现断点钩子；但校验本身也可能被钩。
- **EDR/审计**：监控 `DebugActiveProcess`、跨进程 `WriteProcessMemory` 写代码段、`SetThreadContext` 改 `Eip` 等组合行为；`SeDebugPrivilege` 的使用应重点审计。
- **业务侧**：敏感数据在写入/发送前做来源与完整性校验，避免仅依赖 API 调用结果。
