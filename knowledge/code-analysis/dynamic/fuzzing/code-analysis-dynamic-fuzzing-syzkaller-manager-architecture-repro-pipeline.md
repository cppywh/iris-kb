---
id: code-analysis-dynamic-fuzzing-syzkaller-manager-architecture-repro-pipeline
title: syzkaller syz-manager 架构与 crash 复现流水线：VM 池/RPC/语料库阶段状态机与 extractProg 逆序+二分、minimize、C repro
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: syzkaller-manager-architecture-crash-repro
aliases:
- syz-manager 源码分析
- syzkaller 工作流程
- syzkaller 架构
- crash 复现流水线
- extractProg 逆序与二分
- C repro 提取
tags:
- kernel
- fuzzing
- syzkaller
- syz-manager
- go
- source-analysis
- crash-reproduction
- vm-pool
- rpc
- corpus
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V735
  verified_at: '2026-11-14T06:42:28+08:00'
  notes: '已对照原文与唯一架构图核对：syz-manager（http/workdir: dir、dir/crashes/crashN-T、dir/corpus/*、sshkey）与 VM 内 sshd/syz-fuzzer/syz-executor/RPC/kcov/kernel 拓扑一致；Instance/Pool/Env/Type/ResourcePool/Manager/phase/Crash/Report 结构、RunManager 初始化、vmLoop 调度与 select、extractProg 逆序+二分、minimizeProg/extractC/simplify、corrupted 重跑 3 次均与原文代码摘录相符。修正三处：1) ResourcePool 原文正文称''首部取出''但所引代码 Take() 实为取尾部 cnt 个，卡内改为按代码描述（不再称 FIFO）；2) instancesPerRepro 默认 4 但 maxReproVMs 不足时会下调，canRepro 条件据此改写；3) testTimeouts 梯度按源码 switch 写全。未验证点：未在本机编译/运行 syzkaller 验证；无 PoC（源码架构分析）；无 sources/source_url。'
---

## 一句话结论

`syz-manager` 是 syzkaller 双机 fuzz 架构的 Host 控制中枢：按配置创建 VM 池并启动 RPC Server，Guest 中的 `syz-fuzzer` 主动回连、把输入交给 `syz-executor` 执行并从 `/sys/kernel/debug/kcov` 取覆盖率；manager 用 phase 状态机加载/分类语料并查询 hub，把 VM 分为 fuzzing 与 crash 复现两组循环调度；一旦某个 VM 在控制台输出中被解析出 oops（`Report.Title` 取首行作为去重键），就保存 crash 并进入复现流水线——从日志中先逆序逐个试跑最后执行的程序、再用二分定位触发程序集合、最小化 syscall 序列，最后尝试生成可独立运行的 C 复现器。

## 原理

- **双机与三组件**：Host 侧只有 `syz-manager`（管控、调度、RPC、语料库、HTTP/dashboard）；Guest 侧为 `syz-fuzzer`（引导 fuzz、与 manager RPC、收集覆盖）与 `syz-executor`（执行单个 input 并回送结果）。manager 通过 `Instance.Copy()` 把这两个二进制拷进 VM，通过 `Instance.Forward()` 把 manager 的 RPC 端口转发进 Guest，再以 `Instance.Run()` 启动 `syz-fuzzer` 并在 `timeout` 后停止。
- **VM 抽象与资源池**：`Instance` 接口统一 `Copy/Forward/Run/Diagnose/Close`；`Pool` 接口只有 `Count()` 与 `Create()`；`Env` 承载 OS/Arch/Image/SSHKey/Timeouts 等池级环境；各 VM 类型（qemu 等）在 `init()` 里用 `Register()` 注册进全局 `Types` 表。QEMU 的 `Create()` 会对 `9p` 镜像生成本地 ssh key 与 `init.sh`，并对 “could not set up host forwarding rule”“Device or resource busy” 这类端口占用错误重试上千次。空闲 VM 由 `ResourcePool` 管理（存放空闲 idx 的队列：`Put()` 尾部追加，`Take()/TakeOne()` 从尾部取 cnt 个），`SequentialResourcePool(count, delay)` 以 `10s×Timeouts.Scale` 的间隔逐个投放，起到错峰启动的作用。
- **phase 状态机与语料**：`phaseInit → phaseLoadedCorpus → phaseTriagedCorpus → phaseQueriedHub → phaseTriagedHub`。启动时 `preloadCorpus()` 打开/创建 `corpus.db` 并载入 `sys/<OS>/test` 下的模板（syzlang 形式）；`initStats()` 注册 Prometheus 指标，`initHTTP()` 起管理 HTTP，`initBench()`（可选）每分钟 `minimizeCorpus()` 并把语料长度/运行时间写入 bench 文件。
- **vmLoop 调度**：`vmCount` 中留出 `FuzzingVMs` 做 fuzz，其余（`maxReproVMs`）做复现，一次复现用 `instancesPerRepro` 台 VM（默认 4，`maxReproVMs` 不足 4 时降为 `maxReproVMs`）。外层循环先把 `pendingRepro` 中未被复现的 crash 按 Title 去重后加入 `reproQueue`（同一 Title 同时只复现一个）；`canRepro()` 要求 `phase ≥ phaseTriagedHub`、复现队列非空且 `(numReproducing+1)*instancesPerRepro ≤ maxReproVMs`。满足则取 `instancesPerRepro` 个 VM idx 起协程跑 `runRepro()`，否则把剩余空闲 VM 全部投入 `runInstance()` fuzzing；`select` 处理 `runDone`（crash → `saveCrash` 并转 `pendingRepro`）、`reproDone`（保存复现结果/失败记录）、`shutdown`、`hubReproQueue`、`needMoreRepros` 与 `reproRequest`。
- **crash 识别与去重**：`runInstanceInner` 创建 VM、转发端口、拷贝二进制、拼 `FuzzerCmd` 启动 `syz-fuzzer`，`MonitorExecution()` 解析控制台输出——KASAN 报告通常不 panic，VM 会继续跑，但 dmesg/oops 文本仍会被 `reporter.Parse()` 解析为 `Report`。`Crash` 内嵌 `Report`，`Report.Title` 是 oops 第一行，等于 crash 类型键；`AltTitles` 用于更好的去重，Title/AltTitles 交集为空才视为不同 bug。
- **复现流水线**：`Run()` 先按 crash 类型选 `testTimeouts`（普通为 [3×Program, 20×Program, NoOutputRunningTime] 梯度；内存泄漏去掉第一档；hang 只用 NoOutputRunningTime；no-output/lost connection 用首尾两档），切断 crash 发生之后才启动的程序；`extractProg()` 先取每个进程最后执行的程序、按逆序逐个单跑（多数 crash 由最后那个程序触发），单跑不中再 `extractProgBisect()` 二分出触发集合；随后 `minimizeProg()` 做 syscall 级最小化，`extractC()` 尝试生成独立 C 复现器，失败则 `simplifyProg()/simplifyC()` 简化配置后再试。报告 corrupted 时会重跑最多 3 次。
- **为什么值得掌握**：把 crash 日志变成可交给内核开发者复现的最小 C 程序是 syzkaller 的核心价值；了解 Title 去重、timeout 梯度、`instancesPerRepro` 复现配额与 KASAN 不 panic 的识别方式，能解释“为什么这个 crash 没被复现”“为什么两个不同 bug 被合并”，也是自定义 syscall 描述、扩展 VM 后端和调参（Procs、Timeouts.Scale、FuzzingVMs）的前提。

## 触发条件

- 部署/维护 syzkaller 内核 fuzzing（Host 跑 syz-manager、Guest 为 QEMU 等 VM），需要理解调度、语料与复现流程。
- 出现 crash 但复现失败、复现结果被去重合并、或需要定位该在何处扩展自定义 syscall/驱动描述。
- 分析 syzbot 报告或需要把 crash log 转成最小 C 复现器时，按同一流水线理解各阶段产物。

## 利用步骤

1. 以 `syz-manager -config <cfg>` 启动：`main()` 只加载配置并调用 `RunManager()`；`RunManager` 依次创建 VM Pool（`type != none` 时）、crash 目录、Reporter、Manager，并执行 `preloadCorpus/initStats/initHTTP/collectUsedFiles`、启动 RPC Server。
2. 观察日志中的 phase 进展与每 10 秒一次的 `VMs/executed/cover/signal/crashes` 统计；确认 Guest 已通过 RPC 回连（`firstConnect`）且 fuzzing 实例数量符合 `FuzzingVMs/Procs` 配置。
3. fuzz 实例产生 oops 后，`saveCrash` 落盘到 `workdir/crashes/`；需要复现的 crash 进入 `pendingRepro`，由 `vmLoop` 按 Title 去重后用 4 台 VM 启动 `runRepro → repro.Run`。
4. 复现流程：解析日志 → 逆序单程序试跑 → 二分定位 → 最小化 syscall → 生成 C repro；失败会记录 failed repro，成功则保存最小程序与 C 代码。
5. 调参方向：复现总失败时检查 timeout 梯度与 `Timeouts.Scale`、`VMRunningTime`，确认 Guest 资源与端口转发；疑似同类 crash 被合并时核对 `Report.Title/AltTitles` 与 `GuiltyFile` 等字段。

## PoC

无 PoC（源码架构分析）。原文只给出组件总览图与源码结构，不含可执行利用代码；实际使用按 syzkaller 官方配置模板启动 `syz-manager -config` 即可。

## 变体与关联

- 自定义目标：用 syzlang 描述新增 syscall/驱动后仍需经过同一 manager 调度与复现流水线（见关联的 syzkaller 自定义 proc 驱动卡）。
- 其他 fuzzer 的语料/复现工程：libFuzzer 的 corpus/parallel/dict 工程实践、go-fuzz 的 instrumentation/crasher workflow，与 syz-manager 的 phase/资源池/复现思路可对照。
- 延伸阅读方向：`syz-repro`/`syz-crush` 等子命令对同一复现逻辑的独立封装；hub（syzbot）上传与去重流程；dashboard/asset storage 上报链路。
- 关联：[[code-analysis-dynamic-fuzzing-syzkaller-custom-proc-driver-syzlang]]、[[code-analysis-dynamic-fuzzing-libfuzzer-engineering-corpus-parallel-dict-coverage]]、[[code-analysis-dynamic-fuzzing-go-fuzz-instrumentation-crasher-workflow]]、[[binary-pwn-kernel-cve-2026-64563-rhashtable-stale-iter-p-tipc-uaf-lpe]]。

## 检测与防御

- 运维安全：syz-manager 的 RPC 端口与管理 HTTP 不应暴露到公网；Host 与 Guest 使用隔离网络/快照，Guest 镜像与内核视为不可信输入。
- crash 日志、最小化 repro 与 C 代码可能包含未公开 0day 信息，按敏感数据管理（访问控制、加密存储、上报前脱敏）。
- 资源与稳定性：为 VM 池设置 CPU/内存/磁盘配额与 `Timeouts.Scale` 合理值，避免复现队列长期占用全部 VM；监控 `numReproducing/numFuzzing` 与语料库增长。
- 结果可信度：不要把 Title 去重当作唯一判据，重要 crash 需人工核对 AltTitles、调用栈与 GuiltyFile，避免不同 bug 被合并或同一 bug 反复上报。
