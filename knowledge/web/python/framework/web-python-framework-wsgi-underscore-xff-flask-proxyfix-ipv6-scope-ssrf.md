---
id: web-python-framework-wsgi-underscore-xff-flask-proxyfix-ipv6-scope-ssrf
title: 多层代理下的来源 IP 校验绕过：WSGI 把 X_Forwarded_For 归一化为 X-Forwarded-For，Flask proxy_fix 引号/IPv6 scope 解析差异与 SSRF 地址解析不一致
type: scenario
domain: web
path: web/python/framework
technique: wsgi-underscore-header-xff-flask-proxyfix-ipv6-scope-ssrf-parser-diff
aliases:
- WSGI 下划线头
- X_Forwarded_For
- Flask proxy_fix 绕过
- IPv6 scope 绕过
- XFF 解析差异
- IPv4-mapped IPv6 SSRF
- urlparse 解析不一致
tags:
- python
- flask
- wsgi
- x-forwarded-for
- proxy-fix
- ipv6
- ssrf
- parser-differential
- kong
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:28:12+08:00'
  notes: '已对照原文 Door gap 核对：Via: kong/2.8.3、X_Forwarded_For 经 WSGI 归一化且 Kong 双 XFF 后者在后、Flask proxy_fix 引号与 IPv6 scope 解析差异、IPv4-mapped IPv6 与 urlparse/requests 反斜杠@ 解析差异、DNS 缓存 300s 竞态均与原文一致；已把两处占位关联链接改为真实卡；Kong 2.8.3 为靶场观测版本非受影响版本，未设置 affected_versions。PoC 未独立执行'
---

## 一句话结论

当应用在 Kong/反向代理之后、用 `X-Forwarded-For` 做来源 IP 白名单并在同一服务里提供 SSRF 代理时，可用 WSGI 的头部下划线归一化（`X_Forwarded_For` 与 `X-Forwarded-For` 落到同一个 `HTTP_X_FORWARDED_FOR`，且代理会把两者都转发）伪造 `127.0.0.1`；再用 Flask `proxy_fix` 的引号/IPv6 scope 解析差异绕过其 IP 判断，并用 IPv4-mapped IPv6 或 `urlparse` 与 requests/urllib3 的解析不一致绕过 SSRF 黑名单，最终访问仅内网可达的 Kong 管理 API 与后端服务。

## 原理

- **WSGI 头部归一化**：WSGI/CGI 约定把 HTTP 头名转成 `HTTP_` + 大写 + `-`→`_`，因此 `X-Forwarded-For` 与 `X_Forwarded_For` 都变成 `HTTP_X_FORWARDED_FOR`。应用若只按“最后一个/第一个 XFF 值”取客户端 IP，而前置 Kong 会把自己的 `X-Forwarded-For` 与攻击者传入的 `X_Forwarded_For` 都转发（后者排在后面），应用就可能取到攻击者伪造的 `127.0.0.1`。
- **Flask proxy_fix 的解析差异**：`ProxyFix` 解析 XFF 时按逗号切分但会把引号包裹的部分当作一个整体，并处理 IPv6 scope（`%` 后缀）。构造带引号/IPv6 scope 的值（如 `::1%...` 形式）可以使其解析结果与应用自己的 IP 判断函数不一致，从而在“proxy_fix 认为是本机/可信”与“应用认为是外部”之间制造差异。
- **SSRF 检查绕过**：应用对 URL 做黑名单/私网校验，但校验与真正发起请求用的库对同一 URL 的解析不同：
  - IPv4-mapped IPv6：`http://[::FFFF:172.18.19.3]:8000/admin/` 在校验函数看来是 IPv6 地址/非黑名单，而连接时映射为内网 IPv4；
  - `urlparse` 与 requests/urllib3 的解析差异：`http://172.18.19.3:8000\@www.aliyun.com/../admin/` 在 Python `urlparse` 与实际 HTTP 客户端的 host/path 解释不同，可能通过“域名白名单”却请求到内网 IP。
- **多层代理的信任边界**：每一层（Kong、WSGI 服务器、Flask、应用代码）对同一个头/URL 的解释不同，任何一层信任上游拼接的值都会把攻击者输入带进最终判断；加上 DNS 缓存窗口，还存在“先通过检查、后解析切换”的竞态变体。

## 触发条件

- 应用部署在 Kong/反代/网关之后，信任 `X-Forwarded-For` 或类似头做来源 IP 白名单。
- WSGI 服务器/框架把头名中的 `-` 与 `_` 归一化，且代理会同时转发攻击者注入的变体头。
- Flask 使用 `ProxyFix`（或等价中间件），其 XFF 解析与应用自身 IP 校验逻辑不一致；目标 Python 版本/库存在 IPv6 scope/引号解析差异。
- 同一服务提供以用户 URL 为参数的代理/抓取功能，SSRF 校验与请求库对 URL 的解析不一致。
- 内网存在仅本机/内网可达的目标（管理 API、flag 接口）。

## 利用步骤

1. 确认响应头/错误信息中的代理标识（如 `Via: kong/...`），推断信任链与 XFF 处理方式。
2. 发送普通请求与带 `X_Forwarded_For: 127.0.0.1` 的请求，对比来源 IP 限制是否被绕过（Kong 同时带两个 XFF 时变体头通常在后）。
3. 若被 Flask proxy_fix 拦截，构造引号/IPv6 scope 形式的 XFF 值，使 proxy_fix 与应用校验对同一值得出不同结论。
4. 对 SSRF 代理接口，先确认黑名单（私网/域名白名单）；尝试 `[::FFFF:172.18.19.3]`、`172.18.19.3\@allowed-domain/../` 等解析差异 payload。
5. 访问内网 Kong 管理 API（如 `/admin/services`）收集后端路由/鉴权信息，再访问后端 flag 接口；必要时配合鉴权绕过与请求走私（另见相关卡）。
6. 若存在 DNS 缓存竞态，可在检查通过后利用缓存过期切换解析到内网地址。

## PoC

```http
POST /proxy HTTP/1.1
Host: target
X-Forwarded-For: a.a.a.a
X_Forwarded_For: 127.0.0.1
Content-Type: application/json

{"url": "http://[::ffff:172.18.19.3]:8000/admin/services", "headers": {}, "data": ""}
```

```json
{"url": "http://172.18.19.3:8000\\@www.aliyun.com/../admin/"}
```

说明：结构复现的通用 payload，代理层/头名/内网地址按目标调整；不访问、不执行。

## 变体与关联

- 变体：请求头名变体不只 `_`，还有大小写、重复头、逗号拼接顺序、`Forwarded` 标准头与 XFF 混用。
- 变体：IPv6 形式还可尝试 `::ffff:7f00:1`、`0:0:0:0:0:ffff:7f00:1`、带 zone id；URL 解析差异可尝试 `@`、反斜杠、userinfo、`..;/`、多点域名等。
- 变体：SSRF 校验换成 DNS 解析后校验时，可用 DNS rebinding/缓存竞态；校验用 `urlparse` 而请求用 requests 时优先找 host 解释差异。
- 关联：[[web-generic-http-smuggling-front-end-acl-bypass-smuggled-request]]（代理层 ACL 绕过）；[[web-generic-ssrf-ip-notation-blacklist-bypass]]（SSRF 私网校验绕过系列）；[[web-generic-http-smuggling-apache-modproxy-hop-by-hop-drop-xforwarded-spoof]]（代理对 X-Forwarded 头的处理差异）。
- 边界：代理剥离下划线头、应用统一用可信代理链校验、SSRF 使用同一解析库并在连接前解析 IP、禁用 IPv6/重定向时失效。

## 检测与防御

- **头信任**：只信任由可信代理写入的 XFF，并在代理层删除客户端传入的同名/变体头（含 `_` 形式）；应用使用代理链中固定跳数的可信值，不要取最后一个/第一个任意值。
- **解析一致**：IP 校验与 SSRF 校验使用同一套 URL/主机解析，并在连接前解析域名、校验所有 A/AAAA 记录的私网属性；拒绝 IPv4-mapped IPv6、userinfo、反斜杠、多重编码等歧义写法。
- **网络**：SSRF 代理出站白名单到必要目标；内网管理 API 加认证且不依赖来源 IP；Kong 管理端口不暴露给业务代理。
- **检测**：请求同时出现 `X-Forwarded-For` 与 `X_Forwarded_For`、XFF 中含引号/IPv6 scope/多个值；对 `[::ffff:`、`\@`、`..;/` 等特征的代理请求告警。
