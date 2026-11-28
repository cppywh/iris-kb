---
id: web-generic-cache-poisoning-fastly-host-header-whitelist-confusion
title: Fastly 主机校验与缓存键认 Fastly-host、回源路由认 Host：白名单校验被附加头绕过，把外部源的 HTML 缓存到白名单域实现跨源 XSS
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: fastly-host-header-split-cache-key-routing-confusion
aliases:
- Fastly-host 头绕过
- Fastly 主机白名单绕过
- 坐标系缓存键
- 跨源缓存 XSS
- Varnish host header 缓存投毒
tags:
- web
- cache-poisoning
- fastly
- varnish
- cdn
- host-header
- cache-key
- xss
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V844
  verified_at: '2026-11-16T04:51:54+08:00'
  notes: 已对照原文与 24 张图核对：img15 Varnish 坐标缓存键片段、img16 /maps/1.0.5/map/4/151/16.png、img17 unknown domain、img18 Host:yous.in+Fastly-host:maps.redacted.com、img19 /test.html Host:redacted-cdn.com+Fastly-host:assets.redacted.com 均与卡片一致；属特定 Varnish 配置与厂商头处理组合，confidence medium 合适，厂商已可能变更；未独立复现
---

## 一句话结论

某 Fastly 服务的 Varnish 配置对地图图片只把从路径提取的坐标放进缓存键（如 `/4/151/16`），完全忽略 Host；Fastly 又用 `Fastly-host` 头做域名白名单校验与缓存键归属，而回源转发用的是 `Host`。攻击者请求时让 `Fastly-host` 取白名单内的受害者域、`Host` 指向任意外部源，就能把外部源（如存在 DOM XSS 的 HTML）的响应缓存到受害者域名下的对应路径，实现跨源 XSS 或内容替换。

## 原理

- **自定义 Varnish 配置缩小了缓存键**：形如下面的规则把 `^/maps/1.0.5/map/(数字)/(数字)/(数字).(png|jpg)$` 的路径提取成 `/z/x/y` 作为 cache key（`set req.http.hash = var.key`），主机名与其余路径组件不参与键，因此不同 Host、不同原始路径的请求会落到同一缓存条目。
- **域名校验与路由使用了不同的头**：Fastly 对未登记域名会直接返回 `Fastly error: unknown domain: <host>`（正常请求 Host 必须在白名单）。但当请求里附带 `Fastly-host` 头（大小写变体如 `Fastly-host`/`fastly-host` 均可）且其值为白名单域名时，域名校验被满足，而 `Host` 头仍可任意改写并原样转发给后端。
- **缓存键归属也取 Fastly-host**：缓存条目按 `Fastly-host` 的值归属到对应站点域名，而实际回源访问的是 `Host` 指向的源。把两者拆开——`Host` 指向攻击者可控或存在漏洞文件的源、`Fastly-host` 指向受害者域——就能把 A 源的内容写进 B 域的缓存键。
- **危害放大**：如果某个在 Fastly 背后的站点（如 `redacted-cdn.com`）存在一个仅在同源下无影响的 DOM XSS HTML 文件，把它以 `Fastly-host: assets.redacted.com` 缓存到 `assets.redacted.com` 下，就把 XSS 搬到了主资产域名的同源上下文，形成严重 XSS；同样可做任意静态内容替换。
- **前提是「同一负载均衡/服务内多个域名」**：文中两个域名在同一 load balancer 之后，因此同一缓存条目可在两域间被读取；若域名分属不同服务或缓存键模式，效果受限。该行为属 Fastly/Varnish 配置与头处理的组合缺陷，厂商规则可能已变化。

## 触发条件

- 目标使用 Fastly，且 Varnish 自定义配置对特定路径使用「只含部分组件」的 cache key（如坐标、参数子集），Host 不参与键。
- Fastly 的域名白名单校验可被 `Fastly-host` 附加头满足，同时 `Host` 仍被转发到后端。
- 同一服务/负载均衡下存在另一个源域（可放置或已存在恶意/有漏洞的 HTML、JS 文件），且其内容可被缓存。
- 受害者会访问被投毒的 URL（如 `assets.redacted.com` 的对应路径）。

## 利用步骤

1. 指纹识别 Fastly：响应头出现 `Fastly-*`、`X-Served-By`、`Via: 1.1 varnish` 等；尝试发送未登记 Host，若返回 `Fastly error: unknown domain: <host>` 说明存在域名白名单。
2. 识别缩小缓存键的路径模式：访问图片/资源类路径，观察 `x-cache-key`/`X-Cache` 与响应变体，确认键只含坐标或部分参数（如 `x-cache-key: /images/logo.png?size=32x32`）。
3. 验证头拆分：请求中同时带 `Host: <任意外部域>` 与 `Fastly-host: <白名单受害者域>`，确认不再报 unknown domain，且响应来自外部源。
4. 构造跨源缓存：让 `Host` 指向存放目标 HTML/JS 的源（如 `redacted-cdn.com/test.html`），`Fastly-host` 设为受害者域，请求对应路径；确认该响应被缓存到受害者域对应的 cache key（`X-Cache: miss` 后 `hit`）。
5. 访问 `https://assets.redacted.com/test.html`（或对应路径）验证返回被缓存的外部内容；若文件含 DOM XSS 即在该源下执行。
6. 该原语也可用于 CP-DoS（注入可缓存错误页）或内容替换，按授权范围使用。

## PoC

```text
# 1) 正常请求：Host 未在白名单 -> Fastly 拒绝
GET /maps/1/1/1 HTTP/1.1
Host: youst.in
# Fastly error: unknown domain: youst.in

# 2) 附加 Fastly-host 后绕过校验，Host 仍被转发
GET /maps/1/1/1 HTTP/1.1
Host: youst.in
Fastly-host: maps.redacted.com

# 3) 把外部源内容缓存到受害者域（缓存键由坐标等路径片段决定，不含 Host）
GET /test.html HTTP/1.1
Host: redacted-cdn.com
Fastly-host: assets.redacted.com
# 之后访问 https://assets.redacted.com/test.html 命中该缓存内容
```

Varnish 配置片段（缩小缓存键的关键实现）：

```varnish
if (req.restarts == 0 && req.url.path ~ "^/maps/1.0.5/map/([0-9]+)/([0-9]+)/([0-9]+).(png|jpg)$") {
    set var.key = "/" var.z "/" var.x "/" var.y;
    set req.http.hash = var.key;
}
```

## 变体与关联

- 同类「缓存键与路由/回源使用不同输入」的问题：重复 Host/绝对 URL 歧义见 [[web-generic-cache-poisoning-host-header-ambiguous-request]]；多标头 301 投毒见 [[web-generic-cache-poisoning-multi-header-scheme-host-redirect-js]]。
- 变体：`Fastly-host` 大小写/重复出现、与其他 `X-Forwarded-*` 头组合可能产生新的校验与缓存键分离点；其他 CDN 也可能存在类似的内部头与 Host 语义分离（如 `X-Original-Host`、`X-Forwarded-Host` 参与键）。
- 边界：该手法依赖具体 Varnish/Fastly 配置；厂商已修改域名校验或把 Host 纳入键后失效。

## 检测与防御

- 缓存层：缓存键必须包含规范化后的 Host；域名白名单校验与实际回源使用的 Host 必须是同一个值；拒绝客户端可控的 `Fastly-host` 等内部头。
- 源站：对 HTML/JS 内容做内容校验与 CSP；不要把可缓存 HTML 放在不校验 Host 的源上。
- 检测：请求中出现 `Fastly-host` 等内部头与 Host 不一致；同一 cache key 出现来自不同回源域的内容；`X-Cache: hit` 但响应内容与源站不符。
