---
id: web-generic-cache-poisoning-ats-fragment-cache-key-mismatch
title: 'Apache Traffic Server 转发 URL fragment 但缓存键忽略它（CVE-2021-27577）：配合反代 # 编码为 %23 与后端 /../ 归一化，把任意响应缓存进其他缓存键'
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: ats-url-fragment-cache-key-mismatch-poisoning
aliases:
- CVE-2021-27577
- ATS URL 片段缓存投毒
- URL fragment 缓存键不一致
- ATS %23 路径投毒
- 片段注入缓存 XSS
tags:
- web
- cache-poisoning
- cdn
- apache-traffic-server
- url-fragment
- url-normalization
- parser-differential
- xss
cve:
- CVE-2021-27577
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V844
  verified_at: '2026-11-16T04:51:52+08:00'
  notes: 已对照原文与 24 张图核对：img03/04 片段共享缓存键、img05 /#/../?r=javascript:alert(1)→%23→归一化→缓存到 / 的时序、img06 /test.js#XYZ→%23→403 缓存到 /test.js 的时序均与卡片一致；CVE-2021-27577 与原文标题一致；原文为译文且未给 ATS 受影响版本区间，versions 留空；缓存 XSS 为原文图示路径，未独立复现
---

## 一句话结论

Apache Traffic Server（ATS）把带 `#fragment` 的请求原样转发给上层代理，尽管 RFC7230 的 origin-form 只允许「绝对路径 + 查询」，而它计算缓存键时只取主机、路径与查询、忽略片段；当上层反向代理把 `#` 编码成 `%23` 拼进路径、后端又做 `/../` 归一化时，攻击者就能让「缓存键是 `/` 或某个静态文件」的条目里存进任意路径/查询产生的响应——可缓存反射 XSS（`/#/../?r=javascript:...` 落到 `/` 的缓存）或让静态资源在缓存里变成错误页。

## 原理

- **RFC 与实际实现的差异**：RFC7230 规定请求目标的 origin-form 是 `absolute-path [ "?" query ]`，不应包含 fragment。ATS 收到 `GET /index.html#Fragment` 时不仅不拒绝，还把片段继续转发给上游；上游反向代理若配了把 `#` 编码为 `%23` 的规则，片段会变成路径的一部分传给后端（`/test.js#XYZ` → `/test.js%23XYZ`）。
- **缓存键不含片段但响应受片段影响**：ATS 用主机、路径、查询生成缓存键，`/index.html#Fragment` 与 `/index.html` 共享同一键；但上游/后端看到的是两条不同请求，响应可能完全不同。于是攻击者可以把「由片段内容决定的响应」写进「普通用户会请求的缓存键」。
- **两条可利用路径**：
  1. 静态文件投毒：`GET /test.js#XYZ` 经反代变成 `/test.js%23XYZ`，S3 等源站对不存在路径返回 403，该 403 被 ATS 缓存到 `/test.js` 键下，所有正常请求 `/test.js` 的用户都拿到 403（缓存 DoS）。
  2. 缓存 XSS：`GET /#/../?r=javascript:alert(1)` 经反代编码后路径含 `%23/../`，后端按 `/../` 归一化把请求折叠成 `/?r=javascript:alert(1)`，返回带脚本的响应；ATS 按忽略片段后的键 `/` 缓存，之后访问主页的用户命中缓存执行脚本。归一化同样可把请求重定向到任意路径，衍生开放重定向与 XSS。
- **为什么是「缓存键 vs 后端解析」的 parser differential**：同一条 URL 在 ATS 的键计算里片段被丢弃，在上游/后端眼里片段是路径数据；差异越大，攻击者对最终缓存内容的控制力越强。

## 触发条件

- 目标前置 Apache Traffic Server 做缓存代理，且版本存在片段转发行为（CVE-2021-27577）。
- ATS 上游还有一层反向代理，且会把 `#` 编码为 `%23`（或等价地把片段并入路径）。
- 后端会对路径做 `/../` 归一化，存在可反射的查询参数（缓存 XSS 路径）；或源站对不存在路径返回可缓存的错误页（静态资源 DoS 路径）。
- 响应可被缓存（有 Cache-Control/Expires 等，或缓存层默认缓存对应状态码）。

## 利用步骤

1. 确认 ATS 在前端：响应头出现 `Via`、`Age`、`X-Cache` 等缓存代理特征；用带随机参数的请求确认缓存命中行为。
2. 验证片段转发：发送 `GET /index.html#Fragment`，在源站日志/回显中观察片段是否以 `%23Fragment` 形式出现在路径里。
3. 验证缓存键忽略片段：先请求 `/test.js` 记录响应，再请求 `/test.js#somethingelse` 观察是否命中同一缓存条目。
4. 静态文件路径：构造 `/test.js#XYZ` 让上游编码为 `/test.js%23XYZ` 并使源站返回可缓存错误（如 403），刷新后普通 `/test.js` 请求即命中缓存错误页。
5. 缓存 XSS 路径：构造 `/#/../?r=javascript:alert(1)`，经上游 `%23` 编码 + 后端 `/../` 归一化折叠为 `/?r=javascript:alert(1)`，响应被缓存到 `/` 键；访问主页触发。
6. 投毒后以无特殊请求头的普通请求复测，确认命中恶意缓存内容。

## PoC

```http
# 1) 片段被转发并被上游编码进路径
GET /index.html#Fragment HTTP/1.1
Host: target.example

# 上游->后端看到的路径类似 /index.html%23Fragment

# 2) 静态资源缓存投毒（源站对 %23 路径返回可缓存 403）
GET /test.js#XYZ HTTP/1.1
Host: target.example

# 之后普通请求命中毒化条目
GET /test.js HTTP/1.1
Host: target.example
# 响应：403（来自缓存）

# 3) 归一化折叠出缓存 XSS
GET /#/../?r=javascript:alert(1) HTTP/1.1
Host: target.example

# 后端实际处理 /?r=javascript:alert(1) 并反射，ATS 按 / 缓存该响应
GET / HTTP/1.1
Host: target.example
# 响应：缓存的 XSS 页面
```

## 变体与关联

- 上游不使用 `%23` 编码但直接把片段拼进路径、或用其他编码/归一化方式让片段影响后端解析时，同样可形成键与响应分离。
- 后端 `/../` 归一化可把请求折叠到任意路径，配合可缓存的 3xx 还能做开放重定向投毒。
- 同族「缓存键与后端解析不一致」：参数隐藏见 [[web-generic-cache-poisoning-unkeyed-query-parameter-cloaking]]，多标头 301 投毒见 [[web-generic-cache-poisoning-multi-header-scheme-host-redirect-js]]。
- 边界：CVE-2021-27577 针对 ATS 的片段处理；若部署中上游会剥离片段或缓存键包含完整请求目标，手法不成立。

## 检测与防御

- 缓存层：拒绝含片段（`#`）的请求或先剥离片段再参与转发与缓存键计算；缓存键与转发目标使用同一份解析结果。
- 源站：不要对含 `%23`、`/../` 的路径做宽松归一化并返回可缓存响应；对错误页加 `Cache-Control: no-store`。
- 检测：请求行中出现 `#`/`%23`/`/../` 组合；同一 URL 的缓存内容与源站当前响应不一致；静态资源突然返回缓存 403。
