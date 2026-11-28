---
id: code-analysis-dynamic-fuzzing-windows-snapshot-fuzzer-crashdump-backends
title: Windows 快照 fuzzer：内核崩溃转储快照、bochscpu/WHV/KVM 后端与脏页恢复
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: windows-snapshot-fuzzer-crashdump-backends
aliases:
- 快照 fuzzer
- snapshot fuzzer
- wtf fuzzer
- 内核崩溃转储快照
- bochscpu
- WHV 后端
- KVM 快照 fuzzing
- 脏页恢复
tags:
- fuzzing
- snapshot
- windows
- crash-dump
- bochscpu
- whv
- kvm
- coverage
- dirty-memory
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V698
  verified_at: '2026-11-13T20:20:28+08:00'
  notes: 已对照原文译文与全部3张截图核对：图01 VTune 热点（WHvMapGpaRange 38.9s、WHvRunVirtualProcessor 13.7s、memcpy、kdmp-parser GetPhysicalPage、OnExitReasonMemoryAccess 等）与原文性能分析一致；图02 IDA 赏金条目（DWARF stack unwinding UAF、Multiple vulnerabilities、libdwarf bugs、corrupted pdb wild pointer，IDA versions up to IDA 7.5）；图03 覆盖率视图（Cov% 80.38%、Blocks Hit、Instr Hit）。卡内快照采集（kdmp-parser/bdump、寄存器/MSR/段）、GPA/GVA/HVA 懒映射、before/after_execution/lin_access/tlb_cntrl 钩子、脏页恢复、WHV int3 覆盖率与 Ram_t 写时复制、RtlDispatchException/KiRaiseSecurityCheckFailure 崩溃检测、ExGenRandom 确定性、IDebugClient 符号、客户端/服务端语料精简均与原文一致。修正：一句话结论原写“比每轮重启快 1~2 个数量级”为原文未给出的量化说法，已改为“大幅降低每轮到达攻击面的开销”；执行后端性能倍数处补充原文“非同一硬件、不能严格对比”的说明。dedup：候选全部 new（jackalope/qemu 等为不同架构），dup-scan.json 无涉及本卡 pair；原文无 CVE/受影响版本区间，未设 affected_versions 正确。未验证点：未复跑 wtf；卡内 PoC 为原文代码骨架；无 sources/source_url。
---

## 一句话结论

在目标即将解析不可信数据的位置用内核调试器断下并生成内核崩溃转储，就得到一份"CPU 状态 + 物理内存"快照；用 bochscpu 软件 CPU 或 WHV/KVM 虚拟机从该状态反复执行，每轮只注入测试用例、记录覆盖率/崩溃/脏页，结束后仅恢复被写过的物理页和 CPU 状态，即可跳过目标漫长的启动与状态构造过程，大幅降低每轮到达攻击面的开销，适合启动慢的 Windows 用户态/GUI 程序与内核驱动。

## 原理

- **为什么用快照**：传统 fuzzing 每个测试用例都要重放目标启动、加载文件、走到解析点；对 IDA 这类启动慢、体积大的程序，开销主要花在到达攻击面之前。快照把"已经到达攻击面的整机状态"固化成 CPU 寄存器/MSR/段描述符 + 物理内存，fuzzer 只需在每轮开始前把状态恢复回来。
- **快照采集**：在内核调试器（如 ntsd）里于目标即将解析输入的位置下断点，中断后生成内核崩溃转储；用 `kdmp-parser`（C++）解析 dump 中的物理页，用 WinDbg JS 脚本（bdump）导出 CPU 状态：通用寄存器、RIP/RFLAGS、CR0/2/3/4/8、XCR0、调试寄存器、MXCSR/FPU、`EFER`/`PAT`/`STAR`/`LSTAR`/`CSTAR`/`SFMASK`/`SYSENTER_CS/ESP/EIP`/`KernelGsBase`/`TSC_AUX`，以及 ES/CS/SS/DS/FS/GS/TR/LDTR 段描述符和 GDTR/IDTR。
- **执行后端**：
  - **bochscpu**：bochs 的 CPU 以 Rust 库 + C 绑定形式提供，是纯软件 CPU，支持 Intel 64 位、分段、特权级、MSR 等，不附带任何设备——fuzzer 里没有磁盘/屏幕/键盘，只有 CPU 与内存。
  - **WHV**：Windows Hypervisor Platform 用户态 API；**KVM**：Linux `/dev/kvm`，两者都提供与 whv 类似的 vCPU 运行/寄存器/内存映射接口，性能高于软件 CPU（文中 WHV 约为 bochscpu 的 15 倍，KVM 裸机约为 WHV 的 10 倍；原文注明两者非同一硬件，不能严格对比）。
- **按需物理内存（GPA 懒映射）**：bochscpu 启动时没有物理内存，访问未映射 GPA 会回调 `bochscpu_mem_missing_page`；回调里分配页对齐内存，dump 中有该页就拷贝，没有就填零（操作系统新分配的内存），再 `bochscpu_mem_page_insert` 建立映射。好处是不必一次性载入整个转储，只有真正用到的内存才映射，实例内存占用小。GPA（客户机物理地址）/GVA（客户机虚拟地址）/HVA（宿主机虚拟地址）三者需区分：写 GVA 要模拟 MMU 解析页表拿到 GPA，跨页访问要特殊处理。
- **钩子与核心机制**（bochscpu）：
  - `before_execution`：取 RIP，记录覆盖率集合，并检查用户注册的断点（int3 或地址表）回调。
  - `after_execution`：指令计数，超过上限调用 `bochscpu_cpu_stop` 判定超时，避免死循环。
  - `lin_access`：内存访问回调；只关心写（`BOCHSCPU_HOOK_MEM_WRITE/RW`），把物理地址加入脏 GPA 集合。
  - `tlb_cntrl`：监听 CR3 变化；CR3 与初始值不同即认为目标发生进程上下文切换，直接停止本轮（避免执行与目标无关的进程）。
  - `interrupt`/`exception`/`phy_access`：异常与物理访问钩子，用于崩溃检测与注入页错误。
- **脏页恢复**：每轮结束只把 `DirtyGpas_` 里的物理页从 dump 写回（dump 中没有的页写零页），并重置 CPU 状态；不必恢复整机内存，这是快照 fuzzing 快的关键。
- **覆盖率**：bochscpu 每执行一条指令即可把 RIP 加入集合，天然获得完整系统覆盖率；WHV 没有这种免费钩子，改用"每个基本块入口一次性 int3 断点"（用 IDA 脚本生成断点地址 JSON），命中后恢复原字节；断点恢复用写时复制（copy-on-write）的页缓存 `Ram_t`，避免遍历数十万个断点逐字节恢复。KVM 同理由用户态断点或插桩实现。
- **崩溃检测**：hook `ntdll!RtlDispatchException` 与 `nt!KiRaiseSecurityCheckFailure`，可捕获用户态异常与栈 Cookie 快速失败；内核目标还可结合 `KeRegisterBugCheckCallback` 一类机制。
- **确定性**：Windows 内核 `nt!ExGenRandom` 内的 `rdrand` 是主要非确定源；在函数内 `rdrand` 处下断点并用确定性 RNG 写入目标寄存器（`Backend->Rdx(Backend->Rdrand())`）。TSC 也可能引入非确定性，需要时同样处理。
- **调试符号**：harness 模块若硬编码结构偏移，换快照/换版本就失效；用 `IDebugClient`/`IDebugControl`（dbghelp/dbgeng）以编程方式加载 dump、解析符号与全局变量，可跨版本复用。
- **语料与分布式**：变异器直接借鉴 libFuzzer/honggfuzz 的算法，覆盖率作为适应度；语料库保存产生新覆盖的测试用例。把 fuzzer 拆成客户端/服务端（服务端持有覆盖率、语料与变异器，客户端执行并回报），可把百万级语料的精简从单核数周缩短到多节点数小时。

## 触发条件

- 目标是 Windows 用户态程序、服务或内核驱动，能在其解析不可信数据前用内核调试器中断并生成内核崩溃转储。
- 目标可被足够确定地重放（无网络/时间/随机数强依赖，或已知非确定源可 hook 掉）；快照点之后不应依赖尚未发生的用户交互。
- 有可用的执行后端：bochscpu（跨平台软件 CPU）、Windows 上的 WHV，或 Linux 上的 KVM（需嵌套虚拟化/裸机支持）。
- 需要编写 harness 模块：知道测试用例要写到哪里（文件缓冲区、内存结构、寄存器/栈），以及何时算"本轮结束"（断点、异常、指令上限）。
- 仅用于授权测试/自有软件与漏洞赏金范围内的目标。

## 利用步骤

1. 在目标中找到"攻击者数据即将被解析"的位置（如文件读取后的解析函数、驱动 IOCTL 分发），用内核调试器在此中断。
2. 生成内核崩溃转储；用 kdmp-parser 提取物理内存，用 bdump 类脚本导出 CPU 状态（寄存器、MSR、段、控制寄存器、FPU）。
3. 初始化后端：创建 vCPU，按快照设置 CPU 状态；注册 GPA 缺失回调，实现"dump 有页拷贝、无页填零"的懒映射。
4. 编写 harness：通过 GVA/GPA 读写把测试用例写入目标缓冲区/结构，必要时修改寄存器或栈；注册退出断点、异常钩子与指令上限。
5. 运行循环：从语料库取种子 → 变异 → 恢复上一轮脏页与 CPU 状态 → 注入测试用例 → 执行 → 收集覆盖率/崩溃/脏页 → 有新覆盖则入语料库。
6. 崩溃去重与复现：保存触发崩溃的测试用例与完整状态，单步/追踪复核；用符号化调试器确认崩溃类型（空指针、栈溢出、UAF、OOB 等）。
7. 调优：用性能剖析确认热点（内存访问错误处理、GVA 翻译、脏页查询），必要时改用 EPT 写保护、userfaultfd、PMU 计数或写时复制页缓存。

## PoC

原文给出完整开源实现（wtf、kdmp-parser、bochscpu 等）与大量代码片段，但无单文件可运行 PoC。最小核心骨架（GPA 懒映射，来自原文）：

```c
void StaticGpaMissingHandler(const uint64_t Gpa) {
  const Gpa_t AlignedGpa = Gpa_t(Gpa).Align();
  const void *DmpPage = reinterpret_cast<BochscpuBackend_t *>(g_Backend)
                            ->GetPhysicalPage(AlignedGpa);
  uint8_t *Page = (uint8_t *)aligned_alloc(Page::Size, Page::Size);
  if (DmpPage) memcpy(Page, DmpPage, Page::Size);   // dump 中有页
  else memset(Page, 0, Page::Size);                  // 新分配内存填零
  bochscpu_mem_page_insert(AlignedGpa.U64(), Page);
}
```

```text
快照 fuzzing 主循环（概念）：
  dump+CPU state ──► restore dirty pages + CPU state
                         │
                    mutate seed ──► inject testcase ──► run
                         ▲                              │
                         └── coverage/crash/dirty ◄─────┘
```

## 变体与关联

- **纯软件 CPU vs 硬件虚拟化**：bochscpu 实现简单、覆盖率免费，但慢；WHV/KVM 快，但需要自己实现覆盖率断点、脏页追踪与页错误注入，见 [[code-analysis-dynamic-fuzzing-whv-kvm-snapshot-backend-ept-userfaultfd-pmu]]。
- **全系统模拟**：qemu-system + 插桩可按 cr3 区分 guest 进程并 fork，实现类似快照/按需执行，见 [[code-analysis-dynamic-fuzzing-qemu-fullsystem-lua-instrument-forkserver]]。
- **进程内插桩 fuzzing**：Jackalope/TinyInst 直接在目标进程内做覆盖率插桩，不需要整机快照，适合无需复杂前置状态的用户态库，见 [[code-analysis-dynamic-fuzzing-jackalope-tinyinst-windows-coverage-fuzz]]。
- **Windows 驱动攻击面**：kAFL 等 KVM 快照方案结合驱动设备/IOCTL 枚举，见 [[code-analysis-dynamic-fuzzing-windows-driver-attacksurface-triplet-kafl-pipeline]]。
- **对比 AFL forkserver**：AFL 的 fork 只复制进程地址空间、不复制内核/设备状态；快照 fuzzer 复制的是整机 CPU+物理内存，能 fuzz 内核与 GUI 程序，但快照点必须自洽（设备状态、句柄等）。
- **典型目标**：IDA 加载器/插件（见 [[code-analysis-dynamic-fuzzing-ida-loader-no-disk-file-io-harness]]）、闭源解析器、Windows 服务、驱动。

## 检测与防御

- **本卡是授权测试/漏洞研究基础设施**；快照与崩溃转储包含目标进程的完整内存（可能含密钥、凭据、用户数据），应加密存储、限制访问并在完成后销毁。
- **目标软件方**：把快照 fuzzing 纳入 CI（对加载器/解析器/协议入口），修复空指针、除零、栈溢出、UAF/OOB；启用 ASan/PageHeap、CFG、ASLR 等缓解降低可利用性。
- **运行环境加固**：限制普通用户创建内核转储/附加调试器（SeDebugPrivilege、`Debug programs` 权限），监控异常的大量崩溃转储写入与 WerFault 行为；虚拟化/嵌套虚拟化能力按需开放。
- **检测信号**：短时间内大量进程崩溃/转储、调试器附加与硬件断点使用、同一主机对同一解析接口的高频调用；生产环境不应出现 fuzzer 类工具与哈希不断变化的输入文件。
