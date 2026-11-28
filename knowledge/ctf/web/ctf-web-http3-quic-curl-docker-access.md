---
id: ctf-web-http3-quic-curl-docker-access
title: 仅 HTTP/3（QUIC）服务访问：浏览器 TCP 404 时用 curl-http3 容器带 --http3 取回内容
type: scenario
domain: ctf
path: ctf/web
technique: http3-quic-curl-docker-access
aliases:
- HTTP/3 访问技巧
- curl --http3
- ymuski/curl-http3
- QUIC 取 flag
- 浏览器打不开 HTTP3
- alt-svc h3
tags:
- ctf
- web
- http3
- quic
- curl
- docker
- protocol
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V742
  verified_at: '2026-11-14T08:21:30+08:00'
  notes: '已对照原文与图04-06核对：图04 登录后提示 HTTP3 request /flag.html，图05 浏览器访问 /flag.html 返回 nginx/1.16.1 404，图06 docker run ymuski/curl-http3 curl -Lv https://.../flag.html --http3 -k 输出 using HTTP/3、h2h3 [:method: GET]、HTTP/3 200、server nginx/1.16.1、alt-svc: h3-29=":443"; ma=86400 与 flag，均与卡一致。原文未涉及组件版本（目标 nginx 1.16.1 属环境版本），不设 affected_versions；dedup top 候选为 HTTP/3 指纹识别等 new。未验证点：未复跑（需 UDP443 可达与 Docker）；frontmatter 无 sources/source_url（来源 xz.aliyun.com/news/11836）。'
---

## 一句话结论

当题目/目标只在 HTTP/3（QUIC over UDP 443）上返回正确内容，普通浏览器与 HTTP/1.1/2 客户端访问会得到 404 或失败时，可以用预编译了 HTTP/3 支持的容器镜像 `ymuski/curl-http3` 执行 `curl --http3 -k` 请求，直接取回目标页面（文章据此拿到 flag）。

## 原理

- HTTP/3 弃用 TCP，改走基于 UDP 的 QUIC；TCP 上的 HTTP/1.1/2 服务与 UDP 443 上的 HTTP/3 服务可以是两套配置/虚拟主机。文章对 `https://host/flag.html` 用浏览器访问得到 nginx 404，而同一 URL 的 HTTP/3 请求返回 200 并带 `alt-svc: h3-29`。
- 浏览器虽然支持 HTTP/3，但会自动降级或受网络/扩展影响，不一定强制走 QUIC；curl 要支持 HTTP/3 需要在编译期链接 Quiche/ngtcp2 等库，自行编译繁琐。
- 现成镜像如 `ymuski/curl-http3` 已内置支持，可直接 `docker run` 使用；`--http3` 强制 HTTP/3，`-k` 忽略自签证书，`-Lv` 跟随跳转并打印协商细节（`using HTTP/3`、`h2h3` 头、`alt-svc`）。

## 触发条件

- 目标确实启用 HTTP/3 且目标资源只在该协议的服务/虚拟主机或配置下返回。
- 攻击者的网络允许 UDP 443 出站（QUIC 常被防火墙/代理拦截），或目标与攻击者三层可达。
- 本地有 Docker 环境（或自编译支持 HTTP/3 的 curl / ngtcp2 客户端）。

## 利用步骤

1. 用浏览器或普通 `curl https://host/flag.html` 访问，确认得到 404/连接异常等“协议不对”的迹象（文章浏览器显示 nginx 404）。
2. 用 curl-http3 镜像发起 HTTP/3 请求：

```bash
docker run -it --rm ymuski/curl-http3 curl -Lv https://url/flag.html --http3 -k
```

3. 观察输出：`using HTTP/3`、`h2h3 [method: GET]`、响应头 `alt-svc: h3-29=":443"` 与 HTTP/3 200，正文即 flag/目标内容。

## PoC

文章命令与关键回显：

```text
$ docker run -it --rm ymuski/curl-http3 curl -Lv https://<target>/flag.html --http3 -k
* using HTTP/3
* h2h3 [:method: GET]
* h2h3 [:path: /flag.html]
...
< HTTP/3 200
< server: nginx/1.16.1
< alt-svc: h3-29=":443"; ma=86400
< content-type: text/html
...
flag{...}
```

## 变体与关联

- 其他 HTTP/3 客户端：编译了 ngtcp2/quiche 的 curl、`h3` 工具、支持 QUIC 的扫描器；Docker 镜像只是最省事的路径。
- 服务发现：UDP 443 的 QUIC 服务通常伴随 TCP 443 的 `alt-svc` 头，可先看响应头确认是否启用 h3。
- 若目标仅做“协议分流访问控制”（只在 h3 上放行某个虚拟主机），这属于配置缺陷而非加密保护，任意 h3 客户端都可访问。

## 检测与防御

- 不要用“协议差异”实现访问控制；敏感资源在所有协议/虚拟主机上统一鉴权。
- 监控 UDP 443 的异常客户端与 QUIC 请求日志；如无业务需要可关闭 HTTP/3。
- 自签证书与 `-k` 跳过校验只影响客户端信任，不构成防护，应配合服务端鉴权。
