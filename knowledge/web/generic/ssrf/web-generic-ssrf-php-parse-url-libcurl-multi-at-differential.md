---
id: web-generic-ssrf-php-parse-url-libcurl-multi-at-differential
title: PHP SSRF 私网校验绕过：parse_url 按最后一个 @ 取公网 host，libcurl 按首个 @ 连内网（多 @ userinfo 解析差异）
type: scenario
domain: web
path: web/generic/ssrf
technique: php-parse-url-libcurl-multi-at-differential
aliases:
- parse_url curl 解析差异
- 多 @ URL SSRF
- userinfo 解析分歧
- check_inner_ip 绕过
- 127.0.0.1@ 公网域名
- PHP SSRF 绕过
tags:
- web
- ssrf
- php
- parse-url
- libcurl
- parser-differential
- userinfo
- loopback
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V757
  verified_at: '2026-11-14T13:51:23+08:00'
  notes: 已对照原文与 img/01-05 核对：图01 靶场首页、图02 parse_url 基础示例、图03 curl_getinfo、图04 parse_url('http://a:@127.0.0.1:80@baidu.com/flag.php') 得 host=baidu.com/pass=@127.0.0.1:80/path=/flag.php、图05 SSRF 回显 string(40) flag，均与卡片一致。已修正两处 libcurl 路径描述：原文截图回显的是 /flag.php 内容（旧版 libcurl 按首个 @ 取 host/port 后路径截断为 /flag.php，残留 @baidu.com 被忽略），原卡『@baidu.com/flag.php 被当作路径 / 路径=/@baidu.com/flag.php』改为 /flag.php；并在触发条件补充新版 libcurl（本地 curl 8.6 实测）会直接拒绝该畸形 URL，需按目标版本实测。dedup 边界：top 候选 web-generic-ssrf-php-parse-url-null-host-curl-loopback-read 为同 parse_url/libcurl 解析器对但畸形形态（单斜杠 host=null）与放行条件不同，与库内其它 parser-differential 卡按不同解析器/形态分卡的惯例一致，dedup_review 理由成立，保留两张；dup-scan.json 无涉及本篇 pair。原文为 CTF 靶场、未标注受影响版本，不设 affected_versions；frontmatter 无 sources/source_url。未验证点：未在旧版 libcurl 环境复跑 PoC。
---

## 一句话结论

PHP 用 `parse_url()` 取 host 做内网校验、再把原始 URL 交给 `curl_init()/curl_exec()` 执行的 SSRF 实现，可被形如 `http://a:@127.0.0.1:80@baidu.com/flag.php` 的多 `@` URL 绕过：`parse_url` 按 RFC 以**最后一个 `@`** 分隔 userinfo 与 host，得到公网域名 `baidu.com`（校验通过）；而 libcurl 按**首个 `@`** 解析，实际连到 `127.0.0.1:80`，请求内网服务读取 flag。

## 原理

- **PHP parse_url 的解析**：RFC 3986 中 authority 为 `[userinfo@]host[:port]`，userinfo 到最后一个 `@` 为止。对 `http://a:@127.0.0.1:80@baidu.com/flag.php`，`parse_url` 得到 `user=a`、`pass=@127.0.0.1:80`、`host=baidu.com`、`path=/flag.php`；校验函数 `gethostbyname('baidu.com')` 解析为公网 IP，`ip2long` 私有网段判断为 false，URL 被放行。
- **libcurl 的解析**：libcurl 对同一字符串按首个 `@` 切分 userinfo，得到主机 `127.0.0.1`、端口 `80`（残留的 `@baidu.com` 在 host:port 解析中被忽略），路径按首个 `/` 截取仍为 `/flag.php`；于是 `curl_exec` 实际向回环地址 80 端口发起请求，拿到内网（web 容器）内的 `flag.php` 内容。
- **为什么成立**：校验端与执行端使用了两套不同的 URL 解析器，且校验端信任自己解析出的 host、执行端又接收原始字符串重新解析。同一个输入在两边「主机」不同，校验看到的不是实际连接的目标，构成 parser differential SSRF。
- **与常见 userinfo 绕过的区别**：常规 `user:pass@evil.com` 是「校验被欺骗去信任前缀、实际连攻击者域名」；本变体利用的是**多个 `@` 时两端取分隔符位置不同**——校验取最后一个 `@`（看到公网域名），libcurl 取第一个 `@`（连内网地址），方向相反且适用于「只禁止内网 IP」的黑名单场景。
- **校验函数的其他弱点**：`preg_match('/^(http|https)?:\/\/.*(\/)?.*$/')` 只做粗略格式匹配；`gethostbyname` 只解析一次（DNS rebinding 也可绕过），且不处理 IPv6/重定向等形态。

## 触发条件

- PHP 应用存在 URL 抓取/预览功能，校验逻辑用 `parse_url($url)['host']` + `gethostbyname`/`ip2long` 判断是否内网，校验后把原始 URL 交给 curl 执行。
- 校验只拦截私有地址（127/10/172.16/192.168），不禁止 userinfo 或多个 `@`。
- libcurl 版本对多 `@` 采用首 `@` 分隔的解析行为（原文环境实测可复现；新版 libcurl（本地实测 8.6）会直接拒绝该畸形 URL，使用前需按目标 libcurl 版本实测）。
- 目标可访问内网 HTTP 服务（如本机 80 端口的应用、容器内 flag 页面）。

## 利用步骤

1. 找到一个接受 `url` 参数并回显 `curl_exec` 结果的 SSRF 入口，确认有内网 IP 黑名单。
2. 先用 `?url=http://127.0.0.1/` 确认被拦截，验证校验存在。
3. 构造多 `@` URL：`?url=http://a:@127.0.0.1:80@公网域名/路径`，让 `parse_url` 的 host 落在公网域名上。
4. 观察回显：若返回内网页面内容（如 flag），说明 libcurl 实际连到了 `127.0.0.1`。
5. 按需调整内网地址/端口/路径（其他内网 IP、管理端口、容器内服务）。

## PoC

```text
# parse_url 视角（PHP）：
#   scheme=http, user=a, pass=@127.0.0.1:80, host=baidu.com, path=/flag.php
#   gethostbyname('baidu.com') → 公网 IP，私有网段判断为 false → 放行
# libcurl 视角：
#   主机=127.0.0.1, 端口=80, 路径=/flag.php（@baidu.com 残留在 host:port 串中被忽略）→ 请求内网 web 服务

GET /challenge.php?url=http://a:@127.0.0.1:80@baidu.com/flag.php HTTP/1.1
Host: target:8233
```

响应 body 中出现内网 `flag.php` 的输出（原文靶场为 `n1book{...}`），证明校验与请求目标不一致。

## 变体与关联

- **单 `@` 前缀白名单变体**：`https://trusted.com@evil.com/` 让字符串前缀/关键词校验误判，见 `[[web-generic-ssrf-url-userinfo-prefix-allowlist-bypass]]`；本卡是「多 `@` + 两端解析器分歧」，方向为放过内网目标。
- **PHP parse_url 其他畸形**：单斜杠导致 `host=null` 落入放行分支，见 `[[web-generic-ssrf-php-parse-url-null-host-curl-loopback-read]]`；反斜杠/编码差异见 `[[web-generic-ssrf-url-parser-differential-allowlist-bypass]]`。
- **同源变体**：`http://a:@127.0.0.1:3306@public.com/` 可把 SSRF 目标指向内网其他端口服务（配合 gopher 需要 scheme 可控）。
- **DNS rebinding**：即使 host 校验正确，解析后到请求前重新解析也可换 IP，见 `[[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]`。

## 检测与防御

- 检测：审计 SSRF 校验是否「先解析 host 再请求原始字符串」；测试带 userinfo/多 `@`、单斜杠、反斜杠、编码的 URL 是否被放行；对比校验解析结果与实际连接目标（可用回连/响应差异验证）。
- 防御：校验与请求使用同一解析器与同一规范化 URL；禁止 URL 中出现 userinfo（`@`），解析后重建 URL 再请求；解析 host 后固定 IP（解析一次并校验该 IP，请求时用该 IP 并带 Host 头），防止解析漂移。
- 防御：改为正向白名单（仅允许明确域名/IP+端口），而非私有网段黑名单；禁止跟随重定向或对每跳重新校验；出口侧限制服务器访问内网/元数据网段。
