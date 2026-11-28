---
id: code-analysis-dynamic-fuzzing-peach-dns-protocol-pit-modeling
title: Peach/GitLab Protocol Fuzzer 协议建模：DNS pit 用 Number/Flags 描述头部、Choice 组合普通与压缩 label、Relation 自动维护 size/count，UDP Publisher + 健康检查 Monitor 跑协议 fuzz
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: peach-dns-protocol-pit-modeling
aliases:
- Peach DNS fuzz
- GitLab Protocol Fuzzer DNS
- pit 文件建模
- DNS QNAME 压缩 label fuzz
- Relation size count 自动修正
- Udp Publisher RunCommand Monitor
- 协议模糊测试数据模型
tags:
- peach
- protocol-fuzzing
- dns
- pit
- data-model
- mutation
- udp
- wireshark
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V857
  verified_at: '2026-11-16T11:29:31+08:00'
  notes: 已对照原文与 6 张截图核对：DNS Header 位域、Question 结构、普通/压缩 label 字节与指针偏移 0xC、Peach Pro 面板（Seed 38326/Speed 7200/hr/FAULTS 0）、Wireshark Malformed Packet 均一致；Number/Flags 位域、Choice 三形态、Relation size/count、Udp/TcpClient Publisher、TcpPort/RunCommand Monitor、exclude 变异器与 maxOutputSize 均与原文示例吻合。编译排障按工具安装教程跳过合理；文章仅验证畸形报文可达、无崩溃，卡内已如实标注（severity low、边界说明），属 fuzzing 工程方法卡而非未证明的漏洞链，且与既有 boofuzz/libFuzzer 等卡为不同工具/建模方式（trigram<0.07）。原文无版本标记，未设 affected_versions 正确；无 CVE；dup-scan.json 无涉及本篇 pair。
---

## 一句话结论

用 Peach（GitLab Protocol Fuzzer）做 DNS 协议模糊测试时，关键是把 RFC1035 报文建成可被变异且始终自洽的 DataModel：头部按位用 Number/Flags 描述，QNAME 用 Choice 组合「全普通 label / 全压缩 label / 普通 label+末尾压缩 label」三种形态，label 长度与 QDCOUNT 用 Relation 跟随实际内容自动修正；再配 UDP/TCP Publisher 与 TcpPort/RunCommand Monitor，即可持续向 DNS 服务器投放畸形查询并用 Wireshark 观察。

## 原理

- **Peach pit 结构**：XML 配置包含 DataModel（数据模型）、StateModel（状态/动作）、Publisher（收发 IO）、Monitor（目标状态观测）与 Test（变异策略）。DataModel 可被 ref 复用，类似继承；变异只作用于 mutable=true 的字段。
- **DNS 头部按位建模**：16 位 ID、1+4+1+1+1+1+3+4 位的 QR/Opcode/AA/TC/RD/RA/Z/RCODE 以及四个 16 位计数字段用 Number 表示，RD 等固定字段设 mutable=false，避免无意义变异。
- **QNAME 的三种合法形态**：普通 label 的首字节高 2 位为 00、低 6 位为 label 长度，后接字符串；压缩 label 高 2 位为 11，与后续字节组成 14 位偏移指针；完整 QNAME 可以是「全普通 label + 0x00」「单个压缩 label」「普通 label + 末尾压缩 label」。用 Choice 把三种 Block 组合，Peach 在每轮随机选一种，覆盖不同解析分支。
- **保持自洽的 Relation**：label 的 6 位 size 字段用 `<Relation type="size" of="id">` 绑定到后随字符串长度；QDCOUNT 用 `<Relation type="count" of="Question">` 绑定 Question 块数量。这样变异字符串内容/数量时长度与计数仍然合法，模糊测试不会大量浪费在必然被丢弃的报文上。
- **Publisher 与 Monitor**：DNS 走 UDP 或 TCP，分别用 Udp/TcpClient Publisher 指向目标 53 端口；TCP 可用 TcpPort Monitor 在每轮结束时判断端口 Closed 产生 Fault；UDP 无连接状态，改用 RunCommand Monitor 执行健康检查脚本（如用 dnspython 查询固定域名，失败返回非 0 即 Fault），把「服务不再响应畸形包」转化为可记录的 fault。
- **变异策略控制**：exclude 掉 DataElementDuplicate/Remove/Swap 等会破坏报文语义的变异器，只保留字段级变异；Test 上设 maxOutputSize 防止畸形长度字段导致超大报文；Random 策略的 MaxFieldsToMutate/SwitchCount 控制每轮变异规模。
- **验证方式**：运行后 Peach 面板显示迭代数与 Fault 计数；Wireshark 抓包可见 Malformed Packet: DNS、标号数量/长度异常等畸形报文，用于确认变异确实到达目标解析器。

## 触发条件

- 已有 Peach 或 GitLab Protocol Fuzzer 可执行环境（Ubuntu 16.04/18.04 自行编译，或使用构建产物）。
- 目标 DNS 服务可达且允许测试；有权限向其发送大量查询。
- 需要针对 DNS 解析器的 label 压缩、长度字段、计数字段等解析分支做模糊测试。

## 利用步骤

1. 编写 pit：定义 Header DataModel（位级字段、固定字段不可变）、Label/Labels DataModel（普通 label 用 Relation 绑定长度）、QNAME DataModel（Choice 三种形态）、DNS DataModel（QDCOUNT 用 Relation 绑定 Question 数量，Question 内 QTYPE/QCLASS 固定为 00 01）。
2. 定义 StateModel：State1 内 output 发送 DNS DataModel，可选 input 用 Blob 吞掉响应（不关心返回值）。
3. 配置 Publisher：`Udp` 或 `TcpClient`，Host/Port 指向被测 DNS；配置 Monitor：TCP 用 `TcpPort`（State=Closed, Action=Fault, When=OnIterationEnd），UDP 用 `RunCommand` 执行健康检查脚本并 `FaultOnNonZeroExit=true`。
4. Test 中设置 `maxOutputSize`，用 `Mutators mode="exclude"` 去掉破坏语义的变异器，选择 Random Strategy 并设置 MaxFieldsToMutate/SwitchCount。
5. 执行 `Peach.exe pits/dns.xml`（或 GitLab 版本对应二进制），观察迭代速度与 Fault 计数；同时 Wireshark 抓包确认发送的报文形态（普通/压缩 label、畸形计数/长度）。
6. 对产生 Fault 的种子做复现与最小化，进入漏洞分析。

## PoC

```xml
<!-- 关键片段：QNAME 三种形态与 Relation 自动修正 -->
<DataModel name="Label">
  <Number name="flag" size="2" value="0" mutable="false"/>
  <Number name="size" size="6"><Relation type="size" of="id"/></Number>
  <String name="id" nullTerminated="false"/>
</DataModel>

<DataModel name="QNAME">
  <Choice>
    <Block ref="Labels"><Blob name="NULL" length="1" valueType="hex" mutable="false" value="00"/></Block>
    <Block ref="Labels"><Number name="flag" value="3" size="2" mutable="false"/><Number size="14"/></Block>
    <Block><Number name="flag" value="3" size="2" mutable="false"/><Number size="14"/></Block>
  </Choice>
</DataModel>

<DataModel name="DNS" ref="Header">
  <Number name="QDCOUNT" size="16" mutable="true"><Relation type="count" of="Query"/></Number>
  <Block name="Query" ref="QNAME" maxOccurs="10">
    <Number name="QTYPE" size="16" valueType="hex" mutable="false" value="00 01"/>
    <Number name="QCLASS" size="16" valueType="hex" mutable="false" value="00 01"/>
  </Block>
</DataModel>

<Test name="Default" maxOutputSize="100000">
  <Strategy class="Random"><Param name="MaxFieldsToMutate" value="6"/><Param name="SwitchCount" value="200"/></Strategy>
  <Mutators mode="exclude">
    <Mutator class="DataElementDuplicate"/><Mutator class="DataElementRemove"/>
    <Mutator class="DataElementSwapNearNodes"/><Mutator class="DataElementSwapNear"/>
  </Mutators>
  <StateModel ref="State"/>
  <Publisher class="Udp"><Param name="Host" value="8.8.8.8"/><Param name="Port" value="53"/></Publisher>
  <Agent ref="TheAgent"/>
</Test>
```

UDP 健康检查 Monitor 脚本（dnspython）：

```python
import dns.resolver
r = dns.resolver.Resolver(); r.nameservers = ['8.8.8.8']
try:
    r.query("www.baidu.com", "A", lifetime=2)
except Exception:
    exit(-1)
```

## 变体与关联

- 变体：把 DNS 换成其他二进制协议时，同样用 Number/Flags 描述位域、用 Relation 维护长度/计数、用 Choice 覆盖可选分支；状态机协议增加多个 State 与 input 动作。
- 关联：boofuzz/libFuzzer 等 fuzzing 工程卡；本卡重点是 Peach pit 的数据建模与 Relation 自洽机制。
- 边界：Peach/GitLab Protocol Fuzzer 需自行编译且依赖 Mono/Pin 版本；UDP 场景只能靠健康检查间接发现目标异常，fault 判定依赖脚本质量；文章未产生实际崩溃，仅验证畸形报文可达。

## 检测与防御

- 检测：DNS 服务日志/流量中出现长度字段与内容不符、label 数量异常、QDCOUNT 与实际 Question 不匹配、压缩指针越界等畸形查询；短时间内大量来自同一来源的异常 DNS 报文。
- 防御：DNS 解析器做严格报文长度/计数校验与边界检查，限制单次查询的 label 数与报文大小；对异常流量做速率限制与告警；测试流量在授权范围内进行。
