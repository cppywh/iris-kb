---
id: code-analysis-reverse-windows-alpc-portlist-completion-callback-intercept
title: Windows 内核拦截 ALPC：遍历 AlpcpPortList 找到目标端口的 CompletionPort，塞入自定义 mini completion packet 回调
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: windows-kernel-alpc-completion-port-callback-intercept
aliases:
- ALPC 内核拦截
- AlpcpPortList 遍历
- IoSetIoCompletionEx 挂钩
- IoAllocateMiniCompletionPacket
- ALPC_NotifyCallback
- SubProcessTag
- 内核 ALPC hook
tags:
- windows
- kernel
- driver
- alpc
- io-completion
- rpc
- hook
- reverse-engineering
- edr
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:06:31+08:00'
  notes: 已对照原文与5图核对：图1 AlpcpAllocateCompletionPacketLookaside→IoAllocateMiniCompletionPacket(AlpcpLookasidePacketCallbackRoutine)，图2 Win7 AlpcpPortList/PortListLock 与 AlpcPortObjectType 相邻布局、图3 Win8+ 布局变化需特征码，图4 WinDbg 回调命中（PacketType=0x3、KeyContext 数组下标0/2/3/12/13/15 与卡一致），图5 dt _ALPC_PORT 偏移（0x00/0x10/0x18/0x20/0x28/0x30）与卡完全一致；加锁、遍历、过滤、IoSetIoCompletionEx 七参调用与原文代码一致。原文未给具体 Windows 版本区间，未设 affected_versions。dedup 候选为 PoolParty/ExCallback 等非同链；dup-scan 无本卡 pair。未编译/运行驱动。
---

## 一句话结论

Windows 的 ALPC 端口在完成通知上使用 IO 完成端口：内核 `AlpcpAllocateCompletionPacketLookaside` 会为目标端口的 CompletionPort 分配带回调的 mini completion packet。驱动只要定位未导出的全局链表 `nt!AlpcpPortList`，遍历 `_ALPC_PORT` 找到目标进程（如 services.exe）且带 `CompletionPort` 的端口，再用 `IoAllocateMiniCompletionPacket` + `IoSetIoCompletionEx` 塞入自己的回调包，就能在不 patch 代码、不触发 PatchGuard 的前提下拦截该端口的 ALPC 消息，并从 KeyContext 的 `SubProcessTag` 判断对应的 RPC 服务。

## 原理

- **完成包机制**：`NtAlpcSetInformation → AlpcpInitializeCompletionList → AlpcpAllocateCompletionPacketLookaside` 会为 ALPC 完成列表批量调用 `IoAllocateMiniCompletionPacket(AlpcpLookasidePacketCallbackRoutine, context)` 分配带回调的 `_IO_MINI_COMPLETION_PACKET_USER`，再通过 IO 完成端口投递。也就是说，完成端口本身就是「回调包」的合法通道。
- **可利用点**：`IoSetIoCompletionEx(CompletionPort, CompletionKey, NULL, NULL, NULL, FALSE, miniPacket)` 可以把一个调用方自行分配的 mini completion packet 直接投到目标端口的 CompletionPort；`FALSE` 表示包由调用方管理。之后内核处理该完成包时会调用 `MiniPacketCallback`，攻击者/安全软件的自定义回调就能拿到 `KeyContext` 等 ALPC 上下文信息。
- **为什么不用常规 hook**：用户态 hook services 的 RPC 会遇到 PPL 保护；内核内联 hook 受 PatchGuard 限制；ALPC_PORT 是 object callback，挂 object 在 Win7 可行，Win8 以上受 PG 限制且只能拦创建、拦不到 ALPC 交换过程；DKOM 改指针不符合安全软件行为。IO 完成回调路线走的是微软既有的完成包机制，不改代码段，因此更稳。
- **定位全局链表**：`nt!AlpcpPortList` 与 `nt!AlpcpPortListLock` 都不导出。Win7 上可以通过公开的 `AlpcPortObjectType` 与这些全局变量的相邻布局定位；Win8 以后布局改变，不能再靠 `AlpcPortObjectType` 推导，只能对 `ntoskrnl` 做特征码扫描（原文要求自行找特征，不公开具体字节）。
- **遍历与加锁**：先 `_interlockedbittestandset64(&gAlpcpPortListLock, 0)` 判断，再用 `ExfAcquirePushLockShared((PULONG_PTR)&gAlpcpPortListLock)` 取共享锁；从链表头 `Flink` 遍历，`CONTAINING_RECORD(pLink, _ALPC_PORT, PortListEntry)` 还原每个端口。
- **`_ALPC_PORT` 关键偏移（随版本变化）**：`+0x00 PortListEntry`、`+0x10 CommunicationInfo`、`+0x18 OwnerProcess`、`+0x20 CompletionPort`、`+0x28 CompletionKey`、`+0x30 CompletionPacketLookaside`。
- **过滤与挂钩**：只对 `OwnerProcess` 的 PID 等于目标进程且 `CompletionPort` 非空的端口挂钩；分配 `IoAllocateMiniCompletionPacket(ALPC_NotifyCallback, alpcPort)`，再 `IoSetIoCompletionEx(alpcPort->CompletionPort, alpcPort->CompletionKey, nullptr, NULL, NULL, FALSE, miniPacket)`。
- **回调数据**：`_IO_MINI_COMPLETION_PACKET_USER` 的关键字段：`+0x10 PacketType`、`+0x18 KeyContext`、`+0x20 ApcContext`、`+0x28 IoStatus`、`+0x30 IoStatusInformation`、`+0x38 MiniPacketCallback`、`+0x40 Context`、`+0x48 Allocated`。`KeyContext` 是数组，常见下标：0=`TppAlpcpExecuteCallback`、2=`AlpcPortType`、3=`TppAlpcpCleanupGroupMemberVFUncs`、12=`LrpcIoComplete`、13=`LrpcServerIoHandlerPtr`、15=`SubProcessTag`（TEB 相关）。
- **SubProcessTag 的作用**：`SubProcessTag` 对应发起 RPC 的服务/进程语义，因此即使不逐字节解析 ALPC 消息，也能先得到「哪个进程向哪个进程发了哪类服务的 RPC」；具体服务参数（创建服务、创建账号、查询系统信息等）需要按 ALPC 协议自行解码，原文明确不提供现成解析。

## 触发条件

- 已能在目标系统执行内核代码（测试签名驱动、BYOVD 入口或双机内核调试环境）。
- 能定位目标 Windows 版本的 `AlpcpPortList`/`AlpcpPortListLock` 地址（特征码扫描或私有符号），并按版本核对 `_ALPC_PORT`、`_IO_MINI_COMPLETION_PACKET_USER` 偏移。
- 目标进程存在带 `CompletionPort` 的 ALPC 端口（如 services.exe 等 RPC 服务进程）。
- 驱动签名/PatchGuard 策略允许加载该驱动（本方法本身不 patch 代码段，但仍需驱动能运行）。

## 利用步骤

1. 扫描 `ntoskrnl` 特征码或以私有符号定位 `AlpcpPortList` 与 `AlpcpPortListLock`；Win7 可先找 `AlpcPortObjectType` 再按布局推导。
2. 取共享锁后从 `AlpcpPortList` 遍历，`CONTAINING_RECORD` 取 `_ALPC_PORT`，筛选 `OwnerProcess` PID 为目标（如 services.exe）且 `CompletionPort != NULL` 的端口。
3. 对目标端口调用 `IoAllocateMiniCompletionPacket(ALPC_NotifyCallback, alpcPort)` 分配回调包。
4. 调用 `IoSetIoCompletionEx` 把该包投递到端口的 `CompletionPort`，`allocPacketInfo=FALSE`；回调随 ALPC 完成通知被调用。
5. 在 `ALPC_NotifyCallback(pMinPacket, pContext)` 中读取 `pMinPacket->KeyContext`，用 `SubProcessTag` 判定服务类型，记录进程/服务对应关系；按目标服务自行解码 ALPC 消息体。
6. 释放锁；驱动卸载时 `IoFreeMiniCompletionPacket` 释放回调包，并确保不再引用目标端口。

## PoC

```c
typedef struct _IO_MINI_COMPLETION_PACKET_USER {
    LIST_ENTRY ListEntry;        // +0x00
    ULONG      PacketType;       // +0x10
    PVOID      KeyContext;       // +0x18
    PVOID      ApcContext;       // +0x20
    LONG       IoStatus;         // +0x28
    ULONGLONG  IoStatusInformation; // +0x30
    VOID (*MiniPacketCallback)(struct _IO_MINI_COMPLETION_PACKET_USER*, VOID*); // +0x38
    PVOID      Context;          // +0x40
    UCHAR      Allocated;        // +0x48
} IO_MINI_COMPLETION_PACKET_USER;

typedef struct _ALPC_PORT_PARTIAL {
    LIST_ENTRY PortListEntry;    // +0x00
    PVOID      CommunicationInfo;// +0x10
    PEPROCESS  OwnerProcess;     // +0x18
    PVOID      CompletionPort;   // +0x20
    PVOID      CompletionKey;    // +0x28
} ALPC_PORT_PARTIAL;

void HookOnePort(ALPC_PORT_PARTIAL* alpcPort) {
    if (!alpcPort->OwnerProcess ||
        PsGetProcessId(alpcPort->OwnerProcess) != TargetProcessId ||
        !alpcPort->CompletionPort) return;

    void* mini = IoAllocateMiniCompletionPacket(ALPC_NotifyCallback, alpcPort);
    if (!mini) return;
    IoSetIoCompletionEx(alpcPort->CompletionPort, alpcPort->CompletionKey,
                        NULL, NULL, NULL, FALSE, mini);
}

/* 遍历：先按版本定位 gAlpcpPortList / gAlpcpPortListLock，持共享锁后 */
for (PLIST_ENTRY p = gAlpcpPortList->Flink;
     p != (PLIST_ENTRY)&gAlpcpPortList->Flink; p = p->Flink) {
    ALPC_PORT_PARTIAL* port = CONTAINING_RECORD(p, ALPC_PORT_PARTIAL, PortListEntry);
    HookOnePort(port);
}
```

回调中 `pMinPacket->KeyContext` 即 ALPC 上下文数组；`((ULONG_PTR*)KeyContext)[15]` 为 `SubProcessTag` 相关值。结构偏移与全局地址随 Windows 版本变化，需在目标版本核对后使用。

## 变体与关联

- 用户态版本：hook `services.exe` 的 RPC 分发会遇 PPL；内核版本用本卡方法绕过 PPL，但依赖驱动加载能力。
- 其他内核挂钩方式：内联 hook 受 PatchGuard 限制；挂 object callback 在 Win8+ 受 PG 限制且只能拦创建；DKOM 摘链隐蔽但不符合安全软件行为。
- 相关内核枚举/拦截技术：[[code-analysis-reverse-windows-ex-callback-object-enum]]（执行体回调对象枚举，同为内核链表遍历）、[[code-analysis-reverse-windows-ncalrpc-rpcview-midl-client]]（用户态 ncalrpc RPC 视图）、[[pentest-c2-poolparty-remote-tp-alpc-insertion]]（ALPC 相关的线程池注入利用面，与本卡的监控拦截方向相反）。
- 边界：`AlpcpPortList` 布局随版本变化、特征码失效会导致遍历错误；回调包生命周期管理不当会 UAF；只能拿到完成通知上下文，具体 ALPC 消息体仍需服务级解码。

## 检测与防御

- **驱动管控**：启用驱动签名强制、HVCI 与易受攻击驱动黑名单，限制测试签名驱动加载；BYOVD 是此类技术的主要入口。
- **检测**：监控非安全厂商驱动对 `ntoskrnl` 数据段（`AlpcpPortList` 附近）的读取与特征码扫描行为；监控驱动调用 `IoSetIoCompletionEx` 向其他进程端口投递自定义完成包、以及新增的 `MiniPacketCallback` 指向非系统模块；关注回调包地址落在未签名驱动。
- **加固**：PatchGuard/HVCI 保持开启；安全软件对自身 ALPC 完成端口与回调做完整性校验；限制普通驱动对内核全局链表的访问。
- **分析用途**：应急时可用本方法确认是否存在驱动在拦截系统 RPC（如服务创建、账号操作），辅助判断凭据窃取或横向移动的监控面。
