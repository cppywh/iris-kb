---
id: web-generic-xss-bwapp-iframe-param-injection
title: iframe 参数注入：ParamUrl 任意 URL/本地文件嵌入，ParamWidth 属性闭合注脚本
type: scenario
domain: web
path: web/generic/xss
technique: iframe-param-injection-attribute-breakout
aliases:
- bWAPP iFrame Injection
- iframe 参数注入
- ParamUrl 任意嵌入
- ParamWidth 闭合 XSS
- iframe src 可控
tags:
- web
- xss
- html-injection
- iframe
- attribute-breakout
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V778
  verified_at: '2026-11-14T19:17:29+08:00'
  notes: 已对照原文核对：Low 无过滤可 ParamUrl=../admin/phpinfo.php 与外部站点嵌入、Medium addslashes 下用 ParamWidth=250"></iframe><script>alert(/xss/)</script> 闭合注入、High htmlspecialchars(ENT_QUOTES) 失效，均与原文一致；0 图（外链 CSDN 未抓取），未在目标环境复跑。dedup 报告 10 候选均非同一链，dup-scan 无涉及 pair。
---

## 一句话结论

页面用请求参数（`ParamUrl`/`ParamWidth`/`ParamHeight`）拼 iframe 标签时，`ParamUrl` 可控即可把任意外部站点或同源本地路径（如 `../admin/phpinfo.php`）嵌入页面；若该参数被过滤，`ParamWidth` 未过滤时可用 `250"></iframe><script>alert(/xss/)</script>` 闭合属性与标签注入脚本，形成反射 XSS。

## 原理

- iframe 是"在当前页嵌入另一文档"的 HTML 标签；`<iframe src="用户输入">` 未做协议/域名/路径校验时，可嵌入任意 URL 或同源相对路径，带来钓鱼（伪造登录界面）、点击劫持素材、绕过同源展示限制等问题。
- 输出进属性上下文时同样需要上下文转义：`ParamWidth="250"></iframe><script>...` 中的 `"` 提前闭合 width 属性，`>` 闭合 iframe 开始标签，后续 `<script>` 成为页面新节点被执行。
- bWAPP 的 medium 只对 ParamUrl 用 addslashes（对 HTML 上下文无效），未过滤宽高参数，因此从宽高突破；high 用 htmlspecialchars(ENT_QUOTES) 后引号被转实体，闭合失败。

## 触发条件

- iframe 的 src/宽高来自请求参数且拼接进 HTML；
- ParamUrl 无协议/域名/路径白名单（可嵌入外站或读取同源敏感页面）；
- 其他参数未做 HTML 属性转义（可闭合注入）。

## 利用步骤

1. 正常请求 `iframei.php?ParamUrl=robots.txt&ParamWidth=250&ParamHeight=250`，确认参数控制 iframe；
2. 改 `ParamUrl=../admin/phpinfo.php` 读取同源敏感页；改 `ParamUrl=https://www.baidu.com` 嵌入外部站点；
3. ParamUrl 被过滤时改宽高参数：`ParamUrl=robots.txt&ParamWidth=250"></iframe><script>alert(/xss/)</script>&ParamHeight=250`，脚本执行。

## PoC

```http
GET /bwapp/iframei.php?ParamUrl=https://www.baidu.com&ParamWidth=250&ParamHeight=250 HTTP/1.1
```

```http
GET /bwapp/iframei.php?ParamUrl=robots.txt&ParamWidth=250"></iframe><script>alert(/xss/)</script>&ParamHeight=250 HTTP/1.1
```

## 变体与关联

- 变体：src 支持 `javascript:`/`data:` 时可直接在 iframe 内执行脚本；宽高进入 style 时用 `;`/`}` 闭合；同源 iframe 可结合 postMessage/点击劫持。
- 关联：HTML 属性闭合注入、点击劫持、iframe src 任意 URL 导致的钓鱼与同源内容展示。
- 边界：high 级别 htmlspecialchars(ENT_QUOTES) 后引号被转义，闭合失效；ParamUrl 若做域名白名单则无法嵌入外站。

## 检测与防御

- 检测：请求参数中出现 iframe 标签片段/引号闭合序列；响应中 iframe src 指向非预期域或相对路径。
- 防御：iframe src 做协议+域名白名单；所有参数输出前按属性上下文转义（ENT_QUOTES）；加 CSP frame-src 限制。
