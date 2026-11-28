---
id: web-generic-xs-leaks-timeless-timing-response-order
title: Timeless Timing 攻击：两个请求同 TCP 包同时到达，用响应返回顺序的概率代替绝对耗时，经 HTTP/2 多路复用远程泄漏服务端处理差异
type: scenario
domain: web
path: web/generic/xs-leaks
technique: timeless-timing-response-order
aliases:
- Timeless Timing
- 并发计时攻击
- 响应顺序侧信道
- h2time
- HTTP/2 多路复用计时
- 网络计时攻击
- XS-Leaks Timing
tags:
- web
- xs-leaks
- side-channel
- timing
- http2
- multiplexing
- h2
- browser
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:47:30+08:00'
  notes: 已对照原文全文核对（img 目录为空，原文插图为外链未落地，无法读图）：传统计时痛点、同包到达（HTTP/2 多路复用/封装）、响应顺序统计、h2time 示例（含 num_padding_params 默认40、时间差符号含义、每轮10~20对≥4轮）、HTTP/1.1 pipeline 放大与 Apache keepalive 默认100 均与原文一致。原文无组件版本，未设 affected_versions。dedup：与既有 XS-Leaks 帧计数/缓存/状态码 oracle 等卡侧信道类型不同，新增成立。未实际跑 h2time。
---

## 一句话结论

当两个请求在服务端处理耗时不同（如查询命中要额外查库、失败立即返回），把两个请求尽量塞进同一个 TCP 报文同时到达服务器，然后反复统计"哪个响应先返回"而不是测量绝对耗时：无差异时两者概率约 50/50，有差异时慢的一方先返回的概率显著低于 50%，由此可远程判断服务端分支/数据存在性；HTTP/2 多路复用（同连接多 stream、响应乱序）让浏览器侧也能可靠构造这种并发，h2time 是原文使用的实现。

## 原理

- **传统网络计时攻击的痛点**：测量的是客户端到服务端的往返耗时，受上下游网络抖动、物理距离与延迟影响，区分 50ms 与 5µs 的差异需要大量请求，且只能逐个字符判断。
- **把"测时间"换成"测顺序"**：假设两个请求 A、B 同时到达服务器。若服务端处理无差异，二者立即返回，回程网络会打乱顺序，先返回者近似 50/50；若处理 B 时多执行一次解密/查询等耗时操作，B 的返回会系统性晚于 A，统计多组后 B 先返回的概率明显小于 50%。
- **同包到达的构造**：攻击者无法控制底层网络，因此要把两个请求放进同一 TCP 报文或同一复用连接：
  - HTTP/2 多路复用：一个 TCP 连接上多个 stream 的帧交错发送、并发处理、响应乱序返回（HTTP/1.1 keep-alive 同一时刻只能一个请求，pipeline 则强制 FIFO 响应，都不适合）；
  - 报文封装：HTTP/1.1 over Tor/VPN 等可把多个流封进一个报文；
  - h2time 还会在请求 URL 上附加 padding 参数（默认 40 个）抵消两个请求开始处理时间的微小差异，尽量让最后字节落在同一个 TCP 数据包。
- **统计而非单次**：每对请求返回一个"第二个响应与第一个响应的时间差（ns）"及两个状态码；只取符号（谁先返回），多对、多轮统计概率。论文显示同精度下所需请求数远少于传统计时攻击。
- **前提**：服务端能并行处理两个请求（现代 HTTP/2 服务端基本满足）；存在可区分服务端路径的二元结果（搜索命中/未命中、缓存命中/未命中、解密成功/失败等）。
- **HTTP/1.1 pipeline 放大变体**：pipeline 单线程顺序处理不能测返回顺序，但可以放大耗时差——A 与 B 各发 1000 次，1ms 差异放大成 1s；放大倍数受中间件 pipeline 上限限制（如 Apache keepalive 默认 100 个请求），响应头只有 keepalive timeout 而无 max 时可无限叠加。

## 触发条件

- 目标应用存在服务端处理时间与用户数据相关且可被跨站触发的二元分支（搜索/列表/缓存/解密等）。
- 攻击者能并发发送请求并观测响应到达顺序：HTTP/2 环境（浏览器 fetch/iframe 或 h2time 客户端）或可封装报文的网络路径。
- 服务端支持并发处理（没有强制串行化两个请求）。
- 能重复足够多轮以统计概率（原文建议每轮 10~20 对、至少 4 轮）。

## 利用步骤

1. 找到二元时间差 oracle：例如 admin 搜索接口命中时额外查询用户表并返回更多数据，未命中立即返回 fail。
2. 用 h2time 等工具构造两个 H2Request（一个探针、一个对照），`H2Time(r1, r2, num_request_pairs=N).run_attack()` 发送请求对并记录每对的时间差与状态码。
3. 统计返回顺序：时间差为负表示第二个请求先返回；只保留符号，计算慢请求先返回的比例，多轮确认偏离 50%。
4. 在浏览器场景中，用大 POST body 阻塞 TCP（Nagle 缓存）后并发两个 fetch，由回调顺序/`Promise.race` 记录谁先返回，重复统计（见关联卡）。
5. 对搜索类 oracle 逐字符爆破：`flag{a`、`flag{ab`…，命中前缀的请求更慢，按概率确定下一字符。

## PoC

```python
# 原文 h2time 示例：两请求并发，统计返回顺序
from h2time import H2Time, H2Request
import logging, asyncio

ua = 'h2time/0.1'
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('h2time')

async def run_two_gets():
    r1 = H2Request('GET', 'https://tom.vg/?1', {'user-agent': ua})
    r2 = H2Request('GET', 'https://tom.vg/?2', {'user-agent': ua})
    logger.info('Starting h2time with 2 GET requests')
    async with H2Time(r1, r2, num_request_pairs=5) as h2t:
        results = await h2t.run_attack()
        print('\n'.join(map(lambda x: ','.join(map(str, x)), results)))
    logger.info('h2time with 2 GET requests finished')

loop = asyncio.get_event_loop()
loop.run_until_complete(run_two_gets())
loop.close()
```

```text
# 结果每行: <第二个请求相对第一个的时间差 ns>, <状态1>, <状态2>
# 时间差为正/负只取符号：负 = 第二个请求先返回；统计“慢请求先返回”的比例偏离 50% 即判定存在处理延迟
```

## 变体与关联

- 浏览器内实现（大 POST body 阻塞 TCP + 两个 fetch 同包 + 逐字符爆破）见 [[web-generic-xs-leaks-browser-tcp-congestion-search-prefix-oracle]]。
- 其它 XS-Leaks 侧信道：帧计数（[[web-generic-xs-leaks-window-length-frame-counting]]）、缓存探测（[[web-generic-xs-leaks-cache-probing]]）、状态码 oracle（[[web-generic-xs-leaks-script-onload-status-code-oracle]]）。
- HTTP/1.1 pipeline 放大：顺序响应无法测顺序，但可用单线程串行把微小耗时差乘以 N 放大；需目标 keepalive 未限制 pipeline 数量。

## 检测与防御

- 检测：同一来源短时间内对同一搜索/查询端点发送大量成对并发请求且请求带 padding 参数；响应顺序统计特征；异常高频的请求对与固定查询前缀。
- 防御：让敏感分支耗时恒定（命中与未命中做等价工作、固定延迟/随机抖动、统一查询与返回结构）；限制跨站请求（Fetch Metadata、CORP/COOP、SameSite Cookie）；对搜索接口加认证、速率限制与查询审计；避免"命中才做额外数据库查询"的可观测实现。
