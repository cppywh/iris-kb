---
id: code-analysis-dynamic-fuzzing-epf-protocol-aware-stateful-simulated-annealing
title: EPF 网络协议模糊测试：Scapy 协议建模 + 状态图遍历 + 遗传种群与模拟退火预算调度
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: epf-protocol-aware-stateful-simulated-annealing
aliases:
- EPF
- Evolutionary Protocol Fuzzer
- 协议感知 fuzzing
- 有状态网络协议 fuzz
- 模拟退火 fuzz 调度
tags:
- fuzzing
- protocol-fuzzing
- stateful
- aflpp
- scapy
- simulated-annealing
- iec104
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V845
  verified_at: '2026-11-16T04:49:34+08:00'
  notes: 已对照原文核对：安装步骤、lib60870 cs104_server_no_threads 样例、fuzz 命令参数（--pcap/--seed/--alpha 0.99999333/--beta 1.0/--smut 0.2/--plimit 1000/--budget 86400）与界面截图（935 crashes/502 suspects）一致；预处理三模块与模拟退火潜力公式、交叉/点变异、链表更新均与原文相符。dedup top 候选均非同一手法（boofuzz 有状态序列 cosine 0.844）。未验证点：文章未给出具体崩溃样本或 CVE，工具论文效果未复现。
---

## 一句话结论

EPF 把网络协议 fuzz 拆成「Scapy 协议建模 + 协议状态图遍历 + 按包类型划分遗传种群」三层预处理，再用「种群级模拟退火预算调度 + 单点交叉/类型感知点变异」驱动 AFL++ 插桩的目标程序，专治传统字节级 fuzz 因 B/S 两端协议校验丢弃畸形包、以及无状态 fuzz 打不到深层状态逻辑的问题。

## 原理

- **为什么必须协议感知**：服务端（及客户端回包校验）会拒绝不符合协议布局的数据包，纯随机变异绝大多数在解析层就被丢掉，产生的程序状态变化和覆盖率极少。EPF 用 Scapy 的协议模型作为「包布局定义」，把变异限制在合法结构内，使输入能推动协议实现进入更深分支。
- **为什么必须状态感知**：协议通信是双向、有状态的。IEC104 中必须先收发 U 型帧（TESTFR/STARTDT）完成链路建立，I/S 型帧对应的 FUZZ 节点才可达。EPF 用无向有环图对协议状态转换建模：每个测试用例单独开连接，沿状态图发送预先设定好的 payload 直到抵达目标 FUZZ 节点，再注入变异包；路径结束即终止信号。这样变异输入才能落在正确的协议阶段。
- **为什么用种群调度**：不同包类型（如 IEC104 的 S/I/U）对覆盖率的贡献潜力不同，固定轮转或随机选型浪费预算。EPF 把每种包类型的语料划成一个「遗传种群」，用模拟退火把计算预算 `t_budget` 在种群间动态分配：种群 c 在第 i 轮有潜力值 ε_c(i)，覆盖率上升则 `ε_c(i+1)=min(1, ε_c(i)/β)`（β 为增长因子），否则 `ε_c(i+1)=ε_c(i)·α`（α∈[0,1) 为损失因子）；ε 降到阈值 ε_thresh 即判定该种群潜力耗尽，切换到下一个种群，全部轮完再重启，直到预算耗尽。这等价于 multi-armed bandit 问题用 FCS（模糊测试配置调度）思路求解，靠概率接受「暂时没收益」的种群来跳出局部最优。
- **进化机制**：种群内个体按适应度排成链表。父本 A 按指数分布选（越靠近链表头、最近增加覆盖率的个体越容易被选中）、母本 B 按均匀分布选；单点交叉按随机切点拼接两个用例的对应片段，再以概率 `p_mut` 对随机选中的数据包字段做类型感知的随机字节替换（spot mutation），避免只重组不突变导致基因多样性枯竭。评估时：引起目标崩溃的用例打 crash 标签；覆盖率快照变化的打 coverage increase 标签。更新种群时，增覆盖率的用例插到链表头并让父母前移；无增益的「坏用例」以概率 ε_c(i)（当前种群潜力值）插入链表尾部，链表长度到 `P_limit` 时淘汰末尾个体——潜力越高的种群越宽容坏用例，保留探索空间。

## 触发条件

- 目标为有源码、可用 AFL++ 编译链插桩的网络服务/协议库（文章以 lib60870 的 `cs104_server_no_threads` 为例）；二进制目标需自行准备 QEMU/其他插桩，该文未覆盖。
- 已有该协议的真实流量 PCAP 作为种子语料（文章用 ICS-pcap 的 iec104.pcap），且 Scapy 已支持该协议模型；应用层还需 EPF 内置对应的 fuzzer 模块（文章仅 iec104，其他协议需按论文 API 自行扩展协议过滤器与状态图）。
- 需要人工定义协议过滤规则（白名单/包类型判定）与状态转换图，这是使用门槛所在。

## 利用步骤

1. 安装 AFL++（`make distribution` 或仅源码插桩用 `make source-only`）与 EPF（Python venv + requirements）。
2. 用 AFL++ 插桩目标：将 lib60870 的 `make/target_system.mk` 中 CC 改为 `afl-clang-fast` 后编译，得到带共享内存覆盖率插桩的 `cs104_server_no_threads`。
3. 准备种子 PCAP 并启动：
   `python -m epf 127.0.0.1 2404 -p tcp --fuzzer iec104 --pcap iec104.pcap --seed 123456 --restart afl_fork "./cs104_server_no_threads" --smut 0.2 --plimit 1000 --alpha 0.99999333 --beta 1.0 --budget 86400`
4. EPF 预处理阶段：解析 PCAP、与 Scapy 模型做启发式匹配确定协议类型并实例化全局 FUZZ 模型；按人工规则过滤重复/不合规包并划分种群；生成状态转换图。
5. 动态分析阶段循环：模拟退火调度种群 -> 选父母交叉+点变异生成子用例 -> 执行引擎在 fork 出的 PUT 子进程运行 -> 前后快照 64KiB 覆盖率共享内存（AFL 映射，覆盖率取非零字节计数）并读取子进程状态（僵尸/失效/停止即判崩溃）-> 打标签更新种群链表 -> 预算耗尽结束。
6. 从结果目录取 crash/高覆盖用例，结合 ASAN 或调试器定位协议实现漏洞（文章只展示 fuzz 界面记录 935 次 crashes，未展开具体 CVE 分析）。

## PoC

文章给出的最小可复现命令即上文第 3 步（EPF 官方 README 的 lib60870/IEC104 样例流程），无独立漏洞 PoC；目标崩溃用例由工具生成，文章未给出具体样本。

## 变体与关联

- 与 boofuzz 有状态序列 fuzz 思路对照：boofuzz 用请求树 + callback/session_variables 携带上一响应，EPF 用状态图遍历 + 种群进化，二者都解决「先建立协议状态再变异」问题，EPF 额外引入覆盖率反馈与预算调度。
- 与 AFL++ 原生网络 fuzz 差异：AFL++ 的 forkserver 面向文件/stdin 输入，EPF 用 `afl_fork` 重启模块管理网络服务进程，仅在 PUT 崩溃时 fork 新实例，避免每轮初始化开销。
- 同目录可关联 syzkaller 自定义 proc 驱动、boofuzz 状态卡等协议/系统调用有状态 fuzz 手法。

## 检测与防御

- 防御视角：对工控/网络协议服务启用健壮性测试与 ASAN 构建，部署前用 EPF 类工具自测；对暴露在网络的 IEC104 等工控端口做访问控制与流量白名单。
- 检测视角：协议解析服务出现异常连接模式（短连接、状态机乱序帧、大量畸形 APDU）可作为 fuzz 行为的弱信号；EPF 每次测试用例单独开连接、按状态图发送固定序列，流量上有明显的模板化握手重复特征。

## 局限与不确定性

- 文章为论文工具的介绍与实验复现，未给出实际发现的漏洞编号或 CVE，工具发现目标崩溃后仍需人工分析可利用性；本卡描述的适用范围与参数语义均以原文为准。
