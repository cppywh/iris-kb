---
id: code-analysis-reverse-anti-debug-debug-object-teb-f24-debugport
title: 调试对象内核机制反调试：TEB+0xF24 调试对象句柄、EPROCESS.DebugPort 关联与 DbgkpSendApiMessage 事件队列
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: debug-object-teb-f24-debugport
aliases:
- DEBUG_OBJECT 反调试
- TEB 0xF24
- DebugPort 清零反调试
- DbgUiConnectToDbg
- NtCreateDebugObject
- DbgkpSendApiMessage
- 调试对象句柄检测
tags:
- windows
- anti-debug
- kernel
- debug-object
- teb
- debugport
- ntdll
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V829
  verified_at: '2026-11-15T21:05:32+08:00'
  notes: 已对照原文《windows下的反调试探究》全文与50张截图核对：DebugActiveProcess→DbgUiConnectToDbg（cmp [fs:18h+0F24h]）→ZwCreateDebugObject 调用号0x21→NtCreateDebugObject→ObInsertObject→句柄存TEB+0xF24；DebugActiveProcess→DbgUiDebugActiveProcess→NtDebugActiveProcess 调用号0x39→ObReferenceObjectByHandle/拒绝调试自身与PsInitialSystemProcess→_DbgkpSetProcessDebugObject 检查EPROCESS+0xBC并写入DEBUG_OBJECT地址；PspExitThread 判断[EPROCESS+0xBC]→DbgkExitProcess/Thread→DbgkpSendApiMessage→DbgkpQueueMessage 从DebugPort取对象→EventList入队→KeSetEvent，均与截图一致。偏移说明（Win10 x64 19041，随版本变化）与原文一致。原文未声明受影响版本故未设。dedup 最高候选为用户态 NtQueryInformationProcess/PEB 检测卡，非同一机制，理由成立。未验证点：未自行复现内核反汇编链。
---

## 一句话结论

Windows 调试器与被调试进程靠内核 `_DEBUG_OBJECT` 建立关联：调试器线程的 `TEB+0xF24` 保存该对象的句柄，被调试进程的 `EPROCESS+0xBC`（DebugPort）保存该对象的地址，调试事件统一经 `DbgkpSendApiMessage` 挂入对象的事件链表；因此扫描 TEB+0xF24、清零 DebugPort，或 hook `NtCreateDebugObject`/`DbgkpSendApiMessage`，都能检测或阻断调试器。

## 原理

- **调试对象由调试器创建**：`DebugActiveProcess` 先调用 `DbgUiConnectToDbg`，后者检查当前线程 `TEB+0xF24` 是否已有值，没有则 `ZwCreateDebugObject`（x64 调用号 0x21）陷入 0 环；内核 `NtCreateDebugObject` 调用 `ObInsertObject` 创建 `_DEBUG_OBJECT` 并返回句柄，句柄被写回调试器线程的 `TEB+0xF24`。
- **对象与目标进程关联**：`DbgUiDebugActiveProcess` 把调试器 `TEB+0xF24` 的调试对象句柄和目标进程句柄一起传给 `NtDebugActiveProcess`（调用号 0x39）。内核用 `ObReferenceObjectByHandle` 取目标 `EPROCESS`，拒绝调试自身与 `PsInitialSystemProcess`，再取调试对象地址，进入 `_DbgkpSetProcessDebugObject`：检查目标 `EPROCESS+0xBC`（DebugPort）是否为 0，然后把 `_DEBUG_OBJECT` 的地址写入该字段。
- **调试事件入队**：被调试进程执行创建线程/进程、加载/卸载 DLL、异常、`OutputDebugString` 等操作时走 5 条 `Dbgk*` 采集路径，最终调用 `DbgkpSendApiMessage`；它经 `DbgkpQueueMessage` 从 `EPROCESS.DebugPort` 取回 `_DEBUG_OBJECT`，把事件挂到 `EventList` 并 `KeSetEvent` 唤醒调试器。`PspExitThread` 也先判断 `[EPROCESS+0xBC]` 是否为 0，非 0 才进入 `DbgkExitThread`/`DbgkExitProcess` 上报退出事件。
- **反调试线索**：调试器进程的每个调试线程在 `TEB+0xF24` 有非 0 调试对象句柄；被调试进程的 `EPROCESS.DebugPort` 非 0 即存在调试器关联。二者是调试关系在内核中的直接状态，不依赖 PEB 等可被用户态伪装的字段。
- **偏移说明**：文中 TEB+0xF24 与 EPROCESS+0xBC 为作者测试的 Windows 10 x64/特定版本偏移，随系统版本变化，实际使用需按目标版本符号确认。

## 触发条件

- 目标为 Windows，调试器通过 `DebugActiveProcess`/带调试标志的 `CreateProcess` 建立调试关系。
- 检测方能在内核态执行（驱动/内核调试）或具备跨进程读取 TEB/EPROCESS 的能力（如驱动读取目标进程 PEB/TEB、或直接读内核内存）。
- 若采用 hook 方案，需要能修改 `ntdll`/`ntoskrnl` 代码或相应函数指针，绕过 PatchGuard/完整性检查。

## 利用步骤

1. **TEB+0xF24 检测调试器**：遍历目标进程线程，读取各线程 `TEB+0xF24`；非 0 说明该线程持有调试对象句柄，即该进程是调试器。用户态可用 `NtQueryInformationThread(ThreadBasicInformation)` 拿 TEB 地址、`ReadProcessMemory` 读取；内核驱动可直接读。
2. **清零 DebugPort**：内核驱动在被调试进程退出/调试事件路径上持续把 `EPROCESS+0xBC` 写 0，使 `DbgkpSendApiMessage` 找不到调试对象、`PspExitThread` 不再走 `DbgkExitProcess`，调试器收不到事件、无法正常接管。
3. **hook NtCreateDebugObject**：在 0 环入口监控/拒绝调试对象创建，缺少调试对象时 `DebugActiveProcess` 失败，调试器无法附加。
4. **hook DbgkpSendApiMessage**：在事件汇聚点记录或阻断所有调试事件（创建线程/进程、模块加载、异常等），可监控调试器行为或让调试器失聪。
5. 验证：附加调试器后观察其是否收不到断点/模块事件、附加列表是否缺少目标进程；注意步骤 2-4 属于内核对抗，文中未给出可直接运行的驱动代码。

## PoC

无直接可运行 PoC。文中给出的可核对事实链（WinDbg 内核调试 + IDA 反汇编，Windows 10 x64 测试环境）：

```text
DebugActiveProcess
  -> DbgUiConnectToDbg: cmp [fs:[0x18]+0xF24], 0
     -> ZwCreateDebugObject(0x21) -> NtCreateDebugObject -> ObInsertObject
     -> 句柄存入 TEB+0xF24
DbgUiDebugActiveProcess
  -> push [fs:[0x18]+0xF24]   ; 调试对象句柄
  -> push [目标进程句柄]
  -> NtDebugActiveProcess(0x39)
     -> ObReferenceObjectByHandle(目标 EPROCESS)
     -> _DbgkpSetProcessDebugObject
        -> cmp [EPROCESS+0xBC], 0   ; DebugPort
        -> mov [EPROCESS+0xBC], DEBUG_OBJECT地址
PspExitThread
  -> cmp dword ptr [EPROCESS+0xBC], 0
  -> 非0: DbgkExitThread / DbgkExitProcess -> DbgkpSendApiMessage
     -> DbgkpQueueMessage -> 从 DebugPort 取 _DEBUG_OBJECT -> EventList 入队
```

## 变体与关联

- 变体（检测）：扫描 TEB+0xF24；查询 `NtQueryObject` 枚举调试对象；比较 `EPROCESS.DebugPort` 是否为 0。
- 变体（阻断/监控）：清零 DebugPort；hook `NtCreateDebugObject`；hook `DbgkpSendApiMessage`/具体 `Dbgk*` 采集函数；用 `ThreadHideFromDebugger` 让线程不向调试器上报（用户态实现见关联卡）。
- 关联：[[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]（用户态通过 `NtQueryInformationProcess` 的 DebugPort/DebugObjectHandle 查询同一内核状态，可被用户态 hook 绕过；本卡是内核机制与内核侧反制）；[[code-analysis-reverse-anti-debug-peb-fields-patch]]（PEB 字段检测与补丁）；[[code-analysis-reverse-anti-debug-kernel-writedr-clear-hardware-breakpoints]]（同为内核驱动反调试，那条清 DR 寄存器）。
- 边界：TEB/EPROCESS 偏移随 Windows 版本变化；PatchGuard 会检测内核代码 hook 与关键结构修改；清零 DebugPort 可能影响系统异常/退出流程，需谨慎测试。

## 检测与防御

- 检测（防守方/分析侧）：监控对 `EPROCESS.DebugPort` 的写入、对 `NtCreateDebugObject`/`DbgkpSendApiMessage` 的 hook、以及短时间内大量读取其他进程 TEB+0xF24 的行为；内核代码完整性校验与 PatchGuard 告警。
- 分析侧应对：使用内核调试而非仅用户态调试；对被清零的 DebugPort 恢复或改用硬件断点/ETW；在 `DbgkpSendApiMessage` 被 hook 时从原始内核镜像恢复。
- 软件作者（反反调试）：不要把调试状态只放在 `DebugPort`/`TEB+0xF24` 单一位置，结合 PEB、API 返回值与代码完整性交叉校验；检测调试器时分散检查点并延迟触发。
