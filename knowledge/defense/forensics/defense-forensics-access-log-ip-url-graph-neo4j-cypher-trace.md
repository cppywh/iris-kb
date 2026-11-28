---
id: defense-forensics-access-log-ip-url-graph-neo4j-cypher-trace
title: access.log 构图溯源：IP→URL 访问图谱导入 Neo4j，Cypher 逐层遍历区分真实攻击者、shell 转手与黑灰产团伙
type: scenario
domain: defense
path: defense/forensics
technique: access-log-graph-neo4j-cypher-attack-trace
aliases:
- 图查询攻击溯源
- access.log 图谱
- Neo4j 应急溯源
- Cypher 溯源
- IP URL 访问图谱
- shell 转手溯源
tags:
- forensics
- log-analysis
- access-log
- neo4j
- cypher
- graph-database
- incident-response
- attack-trace
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V831
  verified_at: '2026-11-15T21:34:10+08:00'
  notes: 已对照 10595 原文全文与图01-06核对：Python 解析字段（line[0]/3/5/6/8/9/11:-1 及 strip/replace）、三个 CSV 表头（:ID,ip,:LABEL / :ID,url,:LABEL / :START_ID,time,method,query,res_length,ua,:END_ID,:TYPE）、md5(ip)/md5(path) 与状态码作 :TYPE、neo4j-import 命令（已恢复原文 ~/Desktop/data 路径）均一致。Cypher 四段逐字核对：3.1 直接路径 + contains 变体、3.2 Conapp.php 展开 LIMIT 500、3.3 contains Conapp.php 反向展开 size>1 LIMIT 500、3.4 候选 IP 再展开 size>1 LIMIT 300；补建稿原缺第 3.4 段，已补入并同步增加利用步骤（现 9 步）。溯源逻辑核对：size((m)--(n))>1 表示重复访问（邻居度数）、关系 time 属性用于判断 /search/2.php 早于 Conapp.php、同时段+同类模板注入+同属盐城东台电信归并团伙，均与原文一致。dedup 最近邻为 defense-forensics-access-log-attack-chain-tool-ua(0.8828) 与 defense-forensics-web-access-log-attacker-ip-triage(0.8915)，verdict=new，无 dup-scan pair。原文未声明版本，affected_versions 保持为空。未验证点：未实际启动 Neo4j 执行四段查询；原文图02-06 为可视化结果（已核对节点与路径）。
---

## 一句话结论

当遗留 shell 被转手贩卖、多个 IP 交叉访问同一后门导致单 ip 时间线溯源混乱时，可以把 Apache access.log 解析成「IP 节点 → URL 节点」的属性图（状态码作关系类型，time/method/query/UA 作关系属性），用 neo4j-import 批量导入后以 Cypher 从后门 URL 出发逐层双向遍历：频繁操作后门的 IP、比它更早访问可疑文件的 IP、再回到这些 IP 的全部访问路径，一层层把真实攻击者、二手 shell 使用者和扫描器/爬虫区分开，并把同时操作、攻击手法相同的 IP 归并为同一团伙。

## 原理

- 图模型天然贴合访问日志：一次访问就是 `IP -[状态码]-> URL` 的一条边，边属性保存 time、method、query、res_length、ua。相比按 IP 分组看文本日志，图谱把「谁还访问过同一个文件」「同一个 IP 还操作过哪些文件」变成一次遍历即可回答的问题。
- 后门被重命名或转手时，单纯按 IP 时间线会断：攻击者换名后的 shell、下家访问同一 shell 的记录、同目录其他文件的访问都分散在不同行里。图谱上从 URL 节点出发看邻居节点的度数（大量重复边 vs 蜻蜓点水），能直接排出操作强度与先后顺序。
- 边的时间属性可用于还原先后：图上点击关系即可看到某文件被访问的时间早于后门文件，从而把「谁先种下、谁后接手」排出来；POST 等异常 method 在关系属性里一目了然。
- 团伙判定依据：多个 IP 同时段操作、访问同一批 URL、且都尝试过同一种攻击（如 `{if:}` 模板注入），再叠加 IP 归属地一致，可作为归并同一团伙的旁证。
- 局限：Cypher 的 `LIMIT` 会导致数据不全，实战需要自建可视化；纯图谱自动化溯源仍需要人工判断攻击意图（后文提到可把 query 里的 `{if:}{endif}` 等特征直接映射为攻击类型标注在关系上）。

## 触发条件

- 需要溯源的 Web 入侵事件具备较完整的 Apache access.log（或可转成相同字段的访问日志），且日志覆盖后门文件的多手访问记录。
- 后门文件被重命名/转手，单 IP 时间线无法直接定位真实攻击者。
- 可接受离线建库：本机或分析机安装 Neo4j，用导入工具批量建图。

## 利用步骤

1. 解析日志：`line = line.strip().split(' ')`，取 `ip=line[0]`、`time=line[3]`（去 `[`）、`method=line[5]`（去引号）、`url=line[6]`（`//` 归一为 `/`）、`status=line[8]`、`res_length=line[9]`、`ua=' '.join(line[11:-1])`（去引号、去逗号）。
2. 生成三个 CSV：`ipItem.csv`（`:ID,ip,:LABEL`，ID 用 md5(ip)，label IPITEM）、`urlItem.csv`（`:ID,url,:LABEL`，ID 用 md5(path)，label URLITEM）、`relationship_ip_url.csv`（`:START_ID,time,method,query,res_length,ua,:END_ID,:TYPE`，`:TYPE` 写状态码）。
3. 用 neo4j-import 批量导入（不要用 py2neo 逐条写，速度差距很大）。
4. 从后门 URL 查访问者：直接匹配后门路径，命中不了就对同目录做 `contains` 扩大范围，看哪些 IP 对后门目录有大量 200 访问。
5. 对重点 IP 展开：从访问过后门的 IP 出发，查它访问过且与它有多条边的 URL，找出其他后门（如 `/search/2.php`）——这个文件往往就是更早的入口。
6. 对可疑 URL 反向展开：查所有访问过该 URL、且关系数大于 1 的 IP（LIMIT 500），看是否出现模板注入等攻击请求、以及时间是否更早。
7. 对候选 IP 再展开：从上一跳得到的 IP 出发，把它关系数大于 1 的全部 200 访问路径拉出来（LIMIT 300），补全每个可疑 IP 的操作面。
8. 交叉时间与手法：把同时段、访问同一批 URL、使用同类攻击载荷的 IP 归并；结合 IP 归属地/运营商信息互相印证。
9. 输出：攻击链（初始入口 → shell → 转手记录）、真实攻击者 IP 清单、干扰 IP（扫描器、爬虫、下家）清单与证据截图。

## PoC

```text
# 日志行解析（Python 片段）
line = line.strip().split(' ')
ip, time, method, url, status, res_length, ua = line[0], line[3].strip("["), line[5].strip('"'), line[6].replace('//','/'), line[8], line[9], ' '.join(line[11:-1]).strip('"').replace(',','')

# 三个 CSV 的表头
# ipItem.csv:               :ID,ip,:LABEL
# urlItem.csv:              :ID,url,:LABEL
# relationship_ip_url.csv:  :START_ID,time,method,query,res_length,ua,:END_ID,:TYPE
```

```bash
# 批量导入（neo4j-import）
./neo4j-import --nodes ~/Desktop/data/ipItem.csv --nodes ~/Desktop/data/urlItem.csv --relationships ~/Desktop/data/relationship_ip_url.csv --into ../data/databases/graph.db
```

```cypher
// 1) 后门路径直接匹配
MATCH path=(p:IPITEM)-[r:`200`]->(q:URLITEM) where q.url="/plugins/layer/mobile/need/wwConapp.php" RETURN path

// 1b) 或者：后门已改名时用 contains 扩大范围
MATCH path=(p:IPITEM)-[r:`200`]->(q:URLITEM) where q.url contains "/plugins/layer/mobile/need" RETURN path

// 2) 后门访问 IP 的所有访问路径（只保留有多条边的关系）
MATCH path=(p:IPITEM)-[r:`200`]->(q:URLITEM) where q.url="/plugins/layer/mobile/need/Conapp.php" with distinct p as m
MATCH path1=(m)-[r:`200`]->(n:URLITEM) where size((m)--(n))>1 return path1 LIMIT 500

// 3) 可疑 URL 的全部访问者，再展开访问者的其他路径
MATCH path=(p:IPITEM)-[r:`200`]->(q:URLITEM) where q.url contains "Conapp.php" with distinct p as m
MATCH path=(m)-[r:`200`]->(n:URLITEM) where size((m)--(n))>1 with distinct n as y
MATCH path=(x:IPITEM)-[r:`200`]->(y:URLITEM) where size((x)--(y))>1 and y.url <>'/' RETURN path limit 500

// 4) 可疑 IP 的全部访问路径（再扩张一跳，LIMIT 300）
MATCH path=(p:IPITEM)-[r:`200`]->(q:URLITEM) where q.url contains "Conapp.php" with distinct p as m
MATCH path=(m)-[r:`200`]->(n:URLITEM) where size((m)--(n))>1 with distinct n as y
MATCH path=(x:IPITEM)-[r:`200`]->(y:URLITEM) where size((x)--(y))>1 and y.url <>'/' with distinct x as a
MATCH path=(a:IPITEM)-[r:`200`]->(b:URLITEM) where size((a)--(b))>1 return path limit 300
```

## 变体与关联

- 变体：把 URL 再拆成目录节点与页面节点（`plugins → layer → ... → wwConapp.php`），可在图上直接看出同目录 shell 被改名替换的轨迹；也可用 `contains` 断言替代拆解。
- 变体：在关系属性里按 query 特征标注攻击类型（`{if:}{endif}`=模板注入、`union select`=注入），让访问路径图直接带语义。
- 关联：[[defense-forensics-access-log-attack-chain-tool-ua]]（单 IP 时间线 + UA 指纹还原攻击阶段，是图溯源的输入与互补视角）。
- 关联：[[pentest-recon-migration-old-site-backup-tarball-source-leak]]（同属从日志/遗留文件出发的溯源与资产线索）。
- 边界：日志不完整、经过 CDN/反代（源 IP 失真）、或攻击者清日志时，图谱结论会失真；Cypher LIMIT 截断可能导致漏节点。

## 检测与防御

- 防御：Web 日志集中采集并保留足够时长，确保含 method/UA/status/长度；对后门目录与可疑文件的历史访问做定期盘点。
- 防御：上线 WAF/IDS 对模板注入、命令执行等载荷留痕，与访问日志按时间对齐，便于图谱叠加攻击类型。
- 检测：同一 URL 出现多个来源 IP 的大规模 200 操作、同目录文件的替换式访问、POST 到陌生 PHP 文件——都是 shell 转手/二次利用的信号。
- 检测：把图谱遍历做成半自动脚本（按已知后门清单批量展开一跳/两跳），应急时先用它排出候选 IP，再人工核验归属地与时间线。

## 备注

原文为一次真实应急：从 `plugins/layer/mobile/need/wwConapp.php` 后门出发，经图谱遍历找到更早的 `/search/2.php` 与多家转手 IP，最终把同时段做模板注入、同属一地电信的两个 IP 归为同一团伙；文中给了 4 段 Cypher 查询与完整的 CSV 建图流程（图 01-06 为 Neo4j 可视化截图）。原文亦自述该方法对可视化与自动化仍有局限。
