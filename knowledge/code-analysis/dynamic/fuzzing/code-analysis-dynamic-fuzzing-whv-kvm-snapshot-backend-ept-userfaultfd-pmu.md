---
id: code-analysis-dynamic-fuzzing-whv-kvm-snapshot-backend-ept-userfaultfd-pmu
title: 快照 fuzzer 的 WHV/KVM 后端：EPT 脏页追踪、userfaultfd 按需分页与 PMU 指令计数超时
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: whv-kvm-snapshot-backend-ept-userfaultfd-pmu
aliases:
- WHV 后端
- KVM 快照后端
- EPT dirty bitmap
- userfaultfd fuzzing
- PMU 指令计数超时
- int3 覆盖率断点
- 快照 fuzzer 性能优化
tags:
- fuzzing
- snapshot
- whv
- kvm
- ept
- userfaultfd
- pmu
- coverage
- determinism
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V698
  verified_at: '2026-11-13T20:20:42+08:00'
  notes: 已对照原文译文与截图核对：图01 VTune 热点印证 WHvMapGpaRange/WHvRunVirtualProcessor 为瓶颈（对应原文 WHvQueryGpaRangeDirtyBitmap/WHvTranslateGva 过慢、改 EPT 只读+写错误追踪与自遍历页表的动机）。卡内 WHV 一次性 int3 覆盖率与 gen_coveragefile_ida.py、Trap Flag/MTF 不可行、switch 表误伤、Ram_t 写时复制恢复、EPT 脏页、WHvTranslateGva 自实现（PML4→PDPT→PD→PT 与 1GB/2MB 大页）、WHvRegisterPendingEvent 页错误注入、CreateTimerQueueTimer+CancelRunVirtualProcessor 超时、ExGenRandom+0xe4 确定性、syscall 的 IA32_FMASK 与 TSS 上下文 TF 丢失、KVM kvm_run mmap、userfaultfd UFFDIO_COPY/ZEROPAGE、PMU MSR_IA32_FIXED_CTR0→PMI→hal!HalpPerfInterrupt、裸机部署约束与 8 节点语料精简均与原文一致。修正：补充原文“KVM 与 WHV 数字非同一硬件、不能严格对比”的说明。dedup：候选全部 new（与 kAFL/qemu/TinyInst 非同链），dup-scan.json 无涉及本卡 pair；原文无 CVE/受影响版本区间，未设 affected_versions 正确。未验证点：未复跑；PoC 为原文代码片段；无 sources/source_url。
---

## 一句话结论

用硬件虚拟化（Windows WHV 或 Linux KVM）实现快照 fuzzer 后端时，性能关键不在"能跑 vCPU"，而在把覆盖率、脏页、超时、页错误注入与确定性逐一映射到虚拟化原语：WHV 用一次性 int3 断点做覆盖率、把内存映射为只读/可执行并用 EPT 写错误追踪脏页、用 `WHvRegisterPendingEvent` 注入页错误、用定时器取消 vCPU；KVM 用 `kvm_run` 共享内存读写寄存器、用 `userfaultfd` 做按需分页、用 PMU 固定计数器溢出（PMI → `hal!HalpPerfInterrupt`）实现精确指令数超时，配合写时复制页缓存与客户端/服务端分布式语料精简，即可获得比软件 CPU 高一个数量级以上的吞吐。

## 原理

- **覆盖率（WHV）**：软件 CPU 可在每条指令前回调拿 RIP，硬件虚拟化没有这种免费钩子。采用"基本块入口一次性软断点"：用户用 IDA 脚本（gen_coveragefile_ida.py）导出所有基本块地址为 JSON，后端初始化时在这些 GPA 写入 `0xcc`，命中后恢复原字节并记录覆盖。代价是初始化时要把各模块放进 IDA 生成清单；Trap Flag 方案太慢，且 WHV 未暴露 Monitor Trap Flag；"用 int3 填充地址空间再做长度分析"会误伤代码段中的 switch 表数据，导致目标异常崩溃，不可行。
- **断点恢复与写时复制**：几十万个覆盖率断点如果每轮都遍历恢复，会抵消一次性断点的收益。`Ram_t` 在添加断点时复制该物理页（并保留 dump 原始页），命中时同时更新缓存页与 RAM 中的 `0xcc`；恢复脏页时若该页有缓存副本就从副本恢复，否则从 dump 恢复。用内存换 CPU 时间，把"每轮遍历断点列表"降为"按脏页恢复"。
- **脏页追踪（WHV）**：`WHvQueryGpaRangeDirtyBitmap` 在实测中异常缓慢。改为在 EPT 中把内存映射为只读/可执行；目标第一次写入触发内存访问退出，后端把该 GPA 记为脏并重新映射为可写，随后同页写入不再退出。这样脏页集合在退出路径上顺带得到。
- **GVA 翻译（WHV）**：`WHvTranslateGva` 也比预期慢，可自行按 CR3 遍历 PML4→PDPT→PD→PT，并处理 2MB/1GB 大页（PS 位）；页不存在时返回 page-not-present，供上层决定是否注入页错误。
- **页错误注入（WHV）**：harness 通过钩子写客户机内存时，目标页可能尚未 fault-in（PTE 无效），直接写会失败且不会触发客户机自己的缺页处理。用 `WHvRegisterPendingEvent` + `WHvX64PendingEventException` 构造 page fault（`DeliverErrorCode=1`、`Vector=WHvX64ExceptionTypePageFault`、错误码含写/用户位、`ExceptionParameter=GVA`），恢复执行后客户机缺页处理会修复 PTE 并回到原指令，第二次钩子调用即可成功写入。
- **超时（WHV）**：用 `CreateTimerQueueTimer` 定时调用 `CancelRunVirtualProcessor` 停止 vCPU；精度不如软件 CPU 的逐指令计数，但足以防止死循环。
- **确定性**：Windows 内核 `nt!ExGenRandom` 的 `rdrand` 是主要非确定源；在 `nt!ExGenRandom+0xe4`（`rdrand rdx`）下断点并用确定性 RNG 写回 RDX。TSC 是另一潜在来源，按目标需要处理。
- **路径跟踪（WHV）**：想用 Trap Flag 模拟软件 CPU 的执行跟踪时，`syscall` 会用 `IA32_FMASK` 屏蔽 RFLAGS 中的 TF，导致内核侧执行丢失；自行改写 FMASK 后可跟踪 `syscall`，但中断/页错误经 TSS 切换上下文时 TF 仍会丢失，最终只保留覆盖率跟踪。
- **KVM 寄存器**：通过 `KVM_GET_VCPU_MMAP_SIZE` + `mmap` 把 `kvm_run` 结构映射到用户态，通用寄存器读写走共享内存，避免每次访问都发 IOCTL。
- **按需分页（KVM/userfaultfd）**：为 RAM 区域注册 userfaultfd，启动轮询线程；缺页时从消息拿到 HVA，换算 GPA，从 dump 取页 `UFFDIO_COPY`，dump 无此页则 `UFFDIO_ZEROPAGE`。与 bochscpu 的 GPA 懒映射等价，但由内核在缺页路径驱动。
- **精确超时（KVM/PMU）**：若硬件支持 PMU，可编程固定性能计数器（`MSR_IA32_FIXED_CTR0`）在达到指定指令数后溢出，产生 PMI 中断（IDT 向量 0xE）；后端在 `hal!HalpPerfInterrupt` 下断点并停止本轮，实现接近指令级的超时。需要正确编程 APIC/性能计数器。
- **部署约束**：嵌套虚拟化在云上并不普遍（如某些 Azure SKU 缺少 unrestricted_guest），文中最终使用支持 PMU 的裸机服务器；KVM 裸机吞吐约为 WHV 的 10 倍（原文注明非同硬件，不能严格对比）。
- **分布式语料精简**：把 fuzzer 拆成客户端/服务端：服务端持有覆盖率、语料与变异器，客户端执行并回报覆盖；百万级 ELF 语料在 8 节点上约 8 小时完成精简，单核则需数周。

## 触发条件

- 需要构建快照 fuzzer 或类似"整机状态恢复"执行器，且已有可用的快照（CPU 状态 + 物理内存转储）。
- 宿主为 Windows（WHV，需开启 Windows Hypervisor Platform）或 Linux（KVM，需 `/dev/kvm`、嵌套虚拟化或裸机）。
- 有目标的基本块清单/符号（覆盖率断点、超时断点、确定性 hook 都需要地址）；无符号时可用模式匹配或自建反汇编。
- 目标可容忍"整页只读 + 写错误"的 EPT 策略，且性能剖析确认脏页查询/翻译是瓶颈。
- 仅用于授权测试与漏洞研究。

## 利用步骤

1. 实现统一后端接口（加载 CPU 状态、读写 GPA/GVA、设置断点、运行、停止、脏页集合），先跑通最小 vCPU 执行。
2. 覆盖率：生成基本块地址清单，在 GPA 写入一次性 `0xcc`；命中回调恢复原字节并记录 RIP；用写时复制页缓存加速断点恢复。
3. 脏页：WHV 将内存映射为只读/可执行，处理写错误退出并重映射可写；或评估 `WHvQueryGpaRangeDirtyBitmap` 是否满足性能。KVM 可用 userfaultfd 或写保护页。
4. 页错误注入：实现 `PageFaultsMemoryIfNeeded(Gva, Size)`，在钩子写内存前检查 GVA 是否已 fault-in；无效则通过 `WHvRegisterPendingEvent` 注入 page fault，返回让本轮重新执行。
5. 超时：WHV 用定时器 `CancelRunVirtualProcessor`；KVM 编程 PMU 固定计数器并在 `hal!HalpPerfInterrupt` 断点停止。
6. 确定性：定位 `nt!ExGenRandom+0xe4` 等 `rdrand` 点并替换为确定性 RNG；记录并消除其他非确定源。
7. 分布式：拆客户端/服务端，服务端保存覆盖率/语料/变异器，客户端并行执行并回报；用多节点做语料精简与崩溃去重。

## PoC

原文给出各机制的代码片段，无独立可运行 PoC。关键骨架：

```c
// WHV：写错误退出 → 标记脏页并重映射为可写
HRESULT WhvBackend_t::OnExitReasonMemoryAccess(const WHV_RUN_VP_EXIT_CONTEXT &Exception) {
    const Gpa_t Gpa = Gpa_t(Exception.MemoryAccess.Gpa);
    const bool WriteAccess = Exception.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessWrite;
    if (!WriteAccess) { __debugbreak(); return E_FAIL; }
    DirtyGpa(Gpa.Align());
    uint8_t *AlignedHva = PhysTranslate(Gpa.Align());
    return MapGpaRange(AlignedHva, Gpa.Align(), Page::Size,
                       WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute);
}

// WHV：注入 page fault 让客户机自己 fault-in 懒加载内存
Exception->ExceptionEvent.EventPending = 1;
Exception->ExceptionEvent.EventType = WHvX64PendingEventException;
Exception->ExceptionEvent.DeliverErrorCode = 1;
Exception->ExceptionEvent.Vector = WHvX64ExceptionTypePageFault;
Exception->ExceptionEvent.ErrorCode = ErrorWrite | ErrorUser;
Exception->ExceptionEvent.ExceptionParameter = PageToFault.U64();
SetRegister(WHvRegisterPendingEvent, &Exception);

// 确定性：nt!ExGenRandom+0xe4 的 rdrand → 确定性 RNG
const Gva_t ExGenRandom = Gva_t(g_Dbg.GetSymbol("nt!ExGenRandom") + 0xe4);
g_Backend->SetBreakpoint(ExGenRandom, [](Backend_t *Backend) {
    Backend->Rdx(Backend->Rdrand());
});
```

KVM 侧：`kvm_run` 通过 `mmap` 共享，userfaultfd 线程用 `UFFDIO_COPY`/`UFFDIO_ZEROPAGE` 缺页填充；超时在 `hal!HalpPerfInterrupt` 下断点。

## 变体与关联

- **软件 CPU 对照**：bochscpu 提供逐指令钩子与免费完整覆盖率，实现简单但慢；本卡是其硬件虚拟化替代方案，整体架构见 [[code-analysis-dynamic-fuzzing-windows-snapshot-fuzzer-crashdump-backends]]。
- **全系统模拟**：qemu-system + LuaQEMU 用 page fault 启发式与 fork 实现类似能力，见 [[code-analysis-dynamic-fuzzing-qemu-fullsystem-lua-instrument-forkserver]]。
- **kAFL**：KVM 快照式内核 fuzzing，同样依赖 VM 快照与 PMU/超时机制，见 [[code-analysis-dynamic-fuzzing-windows-driver-attacksurface-triplet-kafl-pipeline]]。
- **进程内插桩对照**：TinyInst/Jackalope 不需要虚拟机与快照，用动态二进制插桩拿覆盖率，适合无需内核状态的用户态目标。
- **工程权衡**：一次性 int3 覆盖率会在初始化时"污染"代码段（switch 表误判会崩溃），需要在生成清单时排除数据；EPT 只读策略对自修改代码不友好；userfaultfd 需要内核权限与稳定 HVA 映射。

## 检测与防御

- **本卡为 fuzzing 基础设施实现技术**；虚拟机镜像/快照可能包含敏感内存与目标软件，按敏感数据管理。
- **平台侧**：限制普通用户开启嵌套虚拟化/访问 `/dev/kvm`；监控异常的大量 VM 退出、EPT 写保护错误、PMU 编程与 `CancelRunVirtualProcessor` 调用模式。
- **目标软件方**：针对 fuzzer 暴露的攻击面做输入校验、启用 ASan/PageHeap、修复崩溃；对解析器做模糊测试应成为发布流程的一部分。
- **检测信号**：单个进程/VM 高频崩溃与快照恢复、崩溃转储集中产生、同一输入接口的高频调用与畸形输入；结合 EDR/虚拟化日志关联分析。
