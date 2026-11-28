---
id: web-generic-http-smuggling-websocket-upgrade-proxy-mismatch
title: WebSocket 升级请求走私：反向代理误判握手成功保持连接，客户端发 HTTP 直达后端访问内部 REST API
type: scenario
domain: web
path: web/generic/http-smuggling
technique: websocket-upgrade-proxy-smuggling
aliases:
- WebSocket 请求走私
- websocket-smuggle
- 升级握手不一致
- 426 保持连接
- 代理 Upgrade 校验缺陷
- Envoy 1.8.0
tags:
- web
- http-smuggling
- websocket
- reverse-proxy
- nginx
- varnish
- envoy
- ssrf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-15'
affected_versions: Envoy 1.8.0(或更早版本)；Varnish 与 NGINX 为原文所列受影响代理
verification:
  verified_by: verifier-V790
  verified_at: '2026-11-15T00:15:03+08:00'
  notes: 已对照原文与全部61张图（img_small 压缩版逐张读取）核对：场景一 Sec-WebSocket-Version:1111→后端426→代理仍回101并保持 TLS 隧道（图54-57）、受影响代理 Varnish 与 Envoy 1.8.0(或更早)（图57/对应正文）、场景二 NGINX 仅看 Upgrade 头+仅看状态码，healthcheck u= 参数触发 SSRF 拉回 attacker 的 101 后保持连接（图58-61）均与原文一致。原文明确标注 Envoy 1.8.0 或更早，已用 set-versions 记录 affected_versions（Varnish/NGINX 为原文点名/示例代理）。未验证点：PoC 为示意、未复现；frontmatter 无 sources/source_url。
---

## 一句话结论

WebSocket 升级需要「客户端 Upgrade → 代理转发 → 后端 101」三方一致；若反向代理校验不完整——不验证 `Sec-WebSocket-Version`、不检查后端是否真的返回 101（或只看状态码）——就可能在后端实际拒绝升级（426）或响应根本不是 WebSocket 的情况下，仍把客户端连接当作已升级的 WS 隧道保持打开。此时客户端可在这条连接上发送普通 HTTP 请求，代理按隧道原样转发、后端按 HTTP 解析，从而绕过代理的路径 ACL 直接访问内部的私有 REST API。原文点名 Varnish、Envoy 1.8.0 或更早版本，以及 NGINX + 外部可控 SSRF 回调 101 的组合。

## 原理

- **正常升级流程**：客户端发 `Upgrade: websocket` 握手 → 代理检查方法、`Upgrade`、`Sec-WebSocket-Version`、`Sec-WebSocket-Key` 等头，符合则转给后端 → 后端返回 `101 Switching Protocols` 和 `Upgrade`/`Sec-WebSocket-Accept` → 代理检查状态码与头，确认后向客户端回 101，并停止按 HTTP 解析，双方以帧通信。
- **半成功条件**：代理对请求/响应任一侧的校验缺失，就可能出现「代理认为升级成功、后端并未升级」的状态。代理开始不透析字节地转发数据，但后端仍把这个 TCP/TLS 连接当普通 HTTP 连接读取——于是客户端发送的 `GET /internal/... HTTP/1.1` 会被后端当作合法请求处理。
- **场景一：版本号不校验**：客户端故意发送错误的 `Sec-WebSocket-Version: 1111`。Varnish 不校验该头，把请求转给后端；后端因版本错误返回 `426 Upgrade Required`；Varnish 又不检查后端响应状态/头，仍向客户端回 101 并保持连接。客户端随后在同一连接发 HTTP 请求，即可访问只有内网可达的 Private REST API。原文列受影响：Varnish、Envoy 1.8.0（或更早）。
- **场景二：只看 Upgrade 头 + 只看状态码**：NGINX 对任何带 `Upgrade: websocket` 的请求都按升级处理（不验证其余条件），并在响应侧只检查状态码。攻击者先用带 Upgrade 头的 POST 调用后端 healthcheck（其 `u` 参数可控制请求 URL，相当于 SSRF），让后端去请求攻击者服务器；攻击者服务器返回 `HTTP/1.1 101`，后端把 101 透传给 NGINX，NGINX 便认为升级成功并保持连接。实际上后端执行的是 healthcheck、连接未升级，客户端后续可发送 HTTP 访问 `/internal`。
- 该技术本质与 HTTP 请求走私同源：两端对「连接状态/协议切换」的理解不一致，产生了把字节「走私」到后端解析器的通道；区别是触发器是 WS 升级而不是 Content-Length/Transfer-Encoding。

## 触发条件

- 反向代理存在升级校验缺陷（不校验版本/不校验后端响应内容/只看状态码），原文点名 Varnish、Envoy 1.8.0 或更早、NGINX。
- 后端同时暴露公有 WebSocket API 与仅内网可访问的 REST API（或代理 ACL 保护的内部路径）。
- 场景二还需一个外部可控的 SSRF（healthcheck 等），用于让后端向攻击者服务器发起请求并取回 101。
- 攻击者能直连代理并完成 TCP/TLS 握手。

## 利用步骤

1. 识别代理：观察响应头 Server、错误页与升级行为；确认后端有 WS 端点（如 `/api/socket.io/`）与内部 REST 路径（如 `/internal/`）。
2. 场景一：构造握手请求，把 `Sec-WebSocket-Version` 改为错误值（如 `1111`），保留 `Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Key`，发送到代理。
3. 观察代理是否仍返回 `101 Switching Protocols`（尽管后端实际回 426）；若返回 101 且连接保持，说明代理未校验后端结果。
4. 在同一条连接上直接写入普通 HTTP 请求（如 `GET /internal/users HTTP/1.1` + `Host`），读取响应；代理会按隧道转发，后端按 HTTP 处理，从而越过代理 ACL。
5. 场景二：确认 healthcheck 参数（如 `?u=`）可控制后端请求 URL；对其发起带 `Upgrade: websocket` 头的 POST；在攻击者服务器记录后端请求并返回 `HTTP/1.1 101 Switching Protocols`；确认代理把 101 回给客户端并保持连接；随后同连接发 HTTP 访问 `/internal`。
6. 可用 0ang3el/websocket-smuggle 工具复现与批量验证；对每个疑似代理对比「带/不带错误版本号」时的连接行为差异。

## PoC

```http
# 场景一：握手版本错误 + 通过保持的连接访问内部 API（示意，Host/路径按目标替换）
GET /socket.io/?EIO=3&transport=websocket HTTP/1.1
Host: victim.example
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 1111

# 代理回 101 后，在同一连接发送：
GET /internal/api/users HTTP/1.1
Host: victim.example
Connection: keep-alive

```

```text
# 场景二：healthcheck SSRF 回调 101（攻击者服务器侧）
POST /api/health?u=http://attacker.example/101 HTTP/1.1
Host: victim.example
Upgrade: websocket
Connection: Upgrade
...

# attacker.example/101 返回：
HTTP/1.1 101 Switching Protocols
```

（原文基于 0ang3el/websocket-smuggle 的研究，示意图给出三段式流程；未在本环境复现。）

## 变体与关联

- 变体：不同代理对 `Connection` 头、`Sec-WebSocket-Key` 缺失、多个 Upgrade 值的处理差异都可制造半升级；HTTP/2 的 `CONNECT`/扩展 CONNECT 是另一条隧道化路径。
- 关联：常规 HTTP 请求走私见 [[web-generic-http-smuggling-cl-te-basic-chunk-prefix]]、[[web-generic-http-smuggling-varnish-pipeline-cl-residual]]；本文的 SSRF 触发器可参考 SSRF 类卡片。
- 边界：代理严格按 RFC 6455 校验版本与后端 101+`Sec-WebSocket-Accept` 时不成立；后端 WS 层与 REST 层不共享连接/端口时也拿不到内部 API。

## 检测与防御

- 防御：代理严格校验升级请求（方法、`Upgrade`、`Sec-WebSocket-Version: 13`、`Sec-WebSocket-Key`）与后端响应（必须 101 + 正确的 `Upgrade`/`Connection`/`Sec-WebSocket-Accept`），任何不符即断开；升级失败不得保持隧道。
- 防御：修补受影响代理（Envoy 升级到 1.8.0 之后版本），NGINX 不把 SSRF 回调的 101 当升级成功；内部 API 与 WS 入口做网络分段，不只依赖代理 ACL。
- 检测：同一连接内出现 Upgrade 握手后跟随非 WS 帧的明文 HTTP 请求；错误 `Sec-WebSocket-Version` 的握手；healthcheck 参数包含外部 URL 且响应 101 的异常记录。
