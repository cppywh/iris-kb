---
id: tools-nmap-os-detection-probes-fingerprint-matchpoints
title: nmap OS 指纹识别原理：16 个探针、SEQ/OPS/WIN/T/ECN/U1/IE 属性与 MatchPoints 加权匹配
type: scenario
domain: tools
path: tools/nmap
technique: nmap-os-detection-probes-fingerprint-matchpoints
aliases:
- nmap -O 原理
- 操作系统识别原理
- TCP/IP 栈指纹
- nmap-os-db
- MatchPoints
- SEQ OPS WIN T1-T7 ECN U1 IE
- 开机时间预测
tags:
- recon
- nmap
- os-detection
- tcp-ip
- fingerprint
- scanner
- gopacket
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V769
  verified_at: '2026-11-14T17:16:43+08:00'
  notes: 已通读原文全文核对（该文无本地图片，img 目录为空，正文配图均为 hacking8.com 外链未下载）：16 探针构成（13 TCP+1 UDP+2 ICMP）、6 个 SEQ/OPS/WIN/T1 探针选项与窗口序列、ECN SYN+CWR+ECE/URG 63477、T2-T7 标志表、UDP 300 字节 0x43/IP ID 0x1042、两个 ICMP 探针参数、关闭端口随机范围 30000-44780、124 项指纹分组（SEQ/OPS/WIN/T/ECN/U1/IE）、TI/CI/II 取值 Z/RD/RI/BI/I、TS 速率分类与 uptime 计算（>2 年忽略）、MatchPoints 权重表与 0.85 阈值、表达式 >/</范围/或 均与原文一致；卡片补充的 --osscan-guess/--max-os-tries 为 nmap 标准用法（原文未展开，属常识性补充）。原文未显式标注受影响版本，未设 versions。dedup recommendation=new，候选均 new/related（IDS 检测、JA4T 被动指纹等），非同链。
---

## 一句话结论

nmap 的操作系统识别不是读 banner，而是向目标的一个开放 TCP 端口、一个关闭 TCP 端口、一个关闭 UDP 端口和一个 ICMP 端点发送最多 16 个精心构造的探针（13 TCP + 1 UDP + 2 ICMP），从响应中提取 SEQ/OPS/WIN/T1–T7/ECN/U1/IE 等约 124 项协议栈行为属性，再与 `nmap-os-db` 指纹库按 MatchPoints 权重计算匹配概率（默认阈值 0.85）；TCP 时间戳（TS）选项的递增速率还可粗略推算目标开机时间（uptime）。这套逻辑可复用于资产发现/网络空间测绘的自研扫描器。

## 原理

- **利用 RFC 歧义做指纹**：不同操作系统内核对 TCP 序列号生成、TCP 选项的顺序/取值、初始窗口、TTL、IP ID 生成算法、对异常标志组合（NULL/Xmas/ACK/FIN 等）与畸形 ICMP/UDP 的处理各不相同；nmap 用一组固定探针把这些差异“问”出来。
- **探针构成**（源码 `osscan2.cc`）：
  - 6 个 SEQ/OPS/WIN/T1 探针：带 6 种不同 TCP 选项排列与窗口大小（如 1/63/4/4/16/512…），向开放端口发 SYN；
  - 1 个 ECN 探针：SYN+CWR+ECE，URG 指针 63477，观察 ECE/CWR 回显；
  - T2–T7：分别用 NULL、SYN+FIN+URG+PUSH、ACK、FIN+PUSH+URG 等标志发向开放/关闭端口；
  - 1 个 UDP 探针：向关闭 UDP 端口发 300 字节 `0x43`，IP ID=0x1042；
  - 2 个 ICMP：Code 9（Net Admin Prohibited）、Seq 295、120 字节载荷，以及 TOS=RELIABILITY、Code 0、150 字节载荷。
  - 若找不到关闭的 TCP/UDP 端口，nmap 在 30000–44780 随机取值。
- **指纹属性分组**（`nmap-os-db` 中的测试项）：
  - SEQ：TCP ISN 序列分析——GCD（相邻 ISN 差的最大公约数）、ISR（ISN 增长速度）、SP（序列可预测性）、TI/CI/II（TCP/IP、关闭端口/ICMP 的 IP ID 生成类别 Z/RD/RI/BI/I）、SS（TCP 与 ICMP 是否共享 IP ID 序列）、TS（时间戳递增速率分类）；
  - OPS：TCP 选项字符串（L=EOL、N=NOP、M=MSS 值、W=WScale 值、T=Timestamp 两位标志、S=SACK）；
  - WIN：响应窗口大小（W1–W6 对应各探针）；
  - T1–T7：每个探针的 R（是否响应）、DF（不分片）、T（TTL）、TG（按 TTL 猜测初始值 32/64/128/255）、W（窗口）、S/A（seq/ack 与探测值的关系 Z/A/A+/O、Z/S/S+/O）、F（TCP 标志集合）、RD（RST 数据 CRC32）、Q（quirks：保留位非零/URG 指针异常）；
  - ECN：R/DF/T/TG/W/O/CC（拥塞控制回显 S/Y/N/O）/Q；
  - U1：RIPL（ICMP 返回 IP 总长）、RID（IP ID 是否原样返回）、RIPCK（IP 校验和是否被改）、RUCK（UDP 校验和）、RUD（UDP 数据是否被改）；
  - IE：CD（两个 ICMP 的 Code 关系）、DFI（DF 位组合）。
- **MatchPoints 加权匹配**：`nmap-os-db` 开头定义每个测试项的权重（如 SEQ.SP=25%、TS=100%、OPS 每项 20%）；匹配时逐项比较，命中累加权重，最终 accuracy=得分/总分；没有完美匹配时按最高分给出候选，低于 0.85 视为不可靠（`--osscan-guess` 会放宽展示）。
- **表达式**：指纹库值支持 `>`、`<`、范围 `a-b`、或 `a|b|c`；观测值先按十六进制转数字，能转数字才做数值比较，否则按字符串比较。
- **开机时间预测**：TS 探针取每个响应 TCP Timestamp 的 TSval 差值除以发送间隔，得到每秒递增速率；按 2Hz/100Hz/1000Hz 等分类后，用第一个时间戳除以频率得到 uptime，再用当前时间减 uptime 推测 `lastboot`（超过 2 年的结果会被 nmap 忽略，防止伪造）。

## 触发条件

- 目标 IP 可达，且至少有一个开放 TCP 端口与一个关闭 TCP 端口（用于发送不同探针）；关闭 UDP 端口也需可用，否则使用随机端口。
- 目标对原始 TCP/UDP/ICMP 探针有响应；中间防火墙/NAT/IPS 未把异常标志包全部丢弃或改写（会显著降低识别率）。
- 扫描端具备原始套接字权限（root 或 `CAP_NET_RAW`），能自行构造 IP/TCP/UDP/ICMP 头与链路层帧；需要目标 MAC（同网段 ARP 或网关 MAC）。
- 指纹库与目标系统版本匹配（新系统可能只能匹配到家族级别）。

## 利用步骤

1. 先确定开放/关闭端口：`nmap -p80,20 --packet-trace -vv -O <ip>`，观察发包与回包。
2. 发送 SEQ/OPS/WIN/T1 探针（6 个 SYN，按固定选项与窗口序列），记录响应 ISN、TCP 选项、窗口。
3. 发送 ECN 与 T2–T7 探针（不同标志组合到开放/关闭端口），记录 R/DF/TTL/窗口/seq/ack/标志/RST 校验等。
4. 发送 UDP 与 2 个 ICMP 探针，记录 ICMP 返回的 IP 长度/ID/校验和/UDP 校验/数据完整性/Code。
5. 计算指纹：ISN 差的 GCD、ISR 与 SP、IP ID 类别、TS 速率与 uptime、TCP 选项字符串、各 T 测试值。
6. 解析 `nmap-os-db`（Fingerprint/Class/CPE/测试行），按 MatchPoints 权重与表达式规则逐项匹配，输出 accuracy 最高的 OS 候选。
7. 自研实现可用 gopacket/libpcap 构造原始包；链路层目标 MAC 通过路由表 → ARP 缓存 → ARP 广播获取（同网段取目标 MAC，跨网段取网关 MAC）。

## PoC

```bash
# 观察探针与指纹（需 root）
nmap -p80,20 --packet-trace -vv -O 192.168.1.10

# 强制给出最接近的 OS 候选
nmap -O --osscan-guess 192.168.1.10

# 限制重试与超时（快速扫描）
nmap -O --max-os-tries 1 --host-timeout 30s 192.168.1.10
```

## 变体与关联

- 被动指纹：p0f/JA4T 等只观察握手流量（见 `defense-detection-ja4t-ja4ts-ja4tscan-tcp-fingerprint`），不需要发包；本卡是主动 16 探针指纹。
- 扫描检测：nmap 的 SYN/ACK 窗口常量与探针流量特征见 `defense-detection-nmap-scan-et-snort-signatures`；OS 探针的异常标志组合也是 IDS 的强特征。
- TTL 粗判：只看 TTL 猜测 32/64/128/255（TG 属性）是简化版，容易被中间设备改写。
- 自研扫描器：用 gopacket + 原始套接字可复刻探针；无状态扫描（预计算每个目标的探针序列）可提高大规模测绘吞吐。
- uptime 泄露：TCP Timestamp 会暴露主机运行时长，可用于判断补丁/重启窗口；防御上可关闭 TCP timestamps。

## 检测与防御

- 流量检测：ICMP Code 9、带 Timestamp/SACK 特殊排列的 SYN、NULL/Xmas/FIN+PUSH+URG 等异常标志组合、向关闭 UDP 端口发送固定 300 字节 `0x43` 的包，均为 nmap OS 探针特征；IDS/IPS 可基于这些组合告警/阻断。
- 主机/网络加固：关闭不必要的 TCP Timestamp 以减少 uptime 泄露；用中间设备归一化 TTL/窗口/选项；禁止异常标志包；对暴露面做最小化。
- 识别率对抗：防火墙统一 RST、代理/负载均衡改写协议栈行为、蜜罐伪装指纹，可降低 OS 识别准确度。
- 资产方视角：OS 指纹是侦察手段，不能阻止端口/服务探测；应以补丁管理、最小暴露面和分段降低被利用风险。
