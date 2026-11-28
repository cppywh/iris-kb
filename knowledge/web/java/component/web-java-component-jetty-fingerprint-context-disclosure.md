---
id: web-java-component-jetty-fingerprint-context-disclosure
title: Jetty 识别与上下文泄露：Server 头/分号路径/404 版本页，未匹配 Host 与 webapps 目录泄露 Context 列表
type: scenario
domain: web
path: web/java/component
technique: jetty-fingerprint-context-path-disclosure
aliases:
- Jetty 指纹识别
- Jetty 版本识别
- Jetty Context 列表泄露
- Jetty 404 页面版本
- webapps 目录遍历
- Host 头上下文泄露
tags:
- java
- jetty
- fingerprint
- recon
- information-disclosure
- context-path
- host-header
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V799
  verified_at: '2026-11-15T04:52:36+08:00'
  notes: '已对照原文与33图核对：Server: Jetty(9.4.21.v20190926)（图1）、;test 请求 200、404 页 Powered by Jetty:// 9.4.21.v20190926（图4）、Jetty 11.0.12 未匹配 Host 的 404 页 Contexts known to this server 表（图16/18，/test、/、/demo-simple）均与卡一致。修正：Nginx 对比截图实为 /login;test（非同一路径），正文已改为如实描述；防御 API 由虚构的 ErrorHandler.setShowServerInfo/setShowContexts 改为 HttpConfiguration#setSendServerVersion(false) 与 DefaultHandler#setShowContexts(false)（已用本地 Jetty 9.4.35/11.0.25 jar javap 核实）。未验证点：未实测关闭 API 后的页面变化。'
---

## 一句话结论

Jetty 默认会在响应 `Server` 头与 404 错误页中返回版本信息；GET 路径后附加 `;` 可在多数场景区分 Jetty（200）与 Nginx（404）。当根应用未配置或请求的 Host 不在 `virtualHosts` 列表时，Jetty 的 404 页会列出服务器上所有 `Context Path / Display Name / Status / LifeCycle`，未设置根应用时还会暴露 `webapps` 目录内容，为后续攻击提供精确的上下文路径与部署信息。

## 原理

- **Server 头**：Jetty 默认在响应中输出 `Server: Jetty(9.4.27.v20190926)` 等版本串；即使业务代码不打印，容器层也会带出，攻击者据此选择对应版本的 CVE payload。
- **分号路径参数**：Jetty 把 `;` 之后当作路径参数并在路由时忽略，`GET /webadmin/index.action;test` 仍返回 200；原文对 Nginx 另发同类 `GET /login;test` 返回 404（截图路径不同，但说明分号后缀在 Jetty 上不影响路由、Nginx 则找不到文件）。该差异可用于中间件指纹识别（同一行为也可用于绕过前端 ACL，见关联卡）。
- **404 版本页**：Jetty 默认错误页在 `<hr><a href="http://www.eclipse.org/jetty">Powered by Jetty:// 9.4.21.v20190926</a>` 处显示版本。
- **Context 列表泄露**：Jetty 11 的默认 404 页在「No context on this server matched or handled this request」下方渲染 `Contexts known to this server are:` 表格，逐项列出 context path、display name、状态与生命周期。触发条件是请求没有匹配到任何 context——例如根应用不存在、或请求的 Host 不在 `virtualHosts` 列表。
- **Host 头触发**：`demo-simple.xml` 中 `<Set name="virtualHosts">` 只列 `test.local` 与 `172.22.16.108` 时，用 `Host: 127.0.0.1` 请求会落到默认 404 页并泄露全部 context；把 `127.0.0.1` 加入列表后该 Host 不再泄露，但换用任意新的未列出 Host 仍会泄露——说明泄露面是「所有未匹配 Host」，无法靠逐个添加 Host 消除。
- **webapps 目录与上下文表**：未设置根应用时，原文称 Jetty 会显示 `webapps` 里的目录信息；截图中包含 webapps 的 `ls -a`（`demo-simple.war`、`test`、`t.txt` 等）以及未匹配 context 时 `DefaultHandler` 渲染的 context 列表，均泄露已部署应用名称。
- **价值**：版本信息决定 CVE 选择；context 路径与 display name 暴露后台入口（如 `/admin`、`/webadmin`）与业务应用名，供后续路径爆破、认证绕过与文件上传攻击。

## 触发条件

- 目标为 Jetty 且未关闭默认错误页/版本输出（默认配置即可）。
- 分号识别：目标路径在 Jetty 应用内不存在但能被路由（返回 200 或应用错误页），而 Nginx 对同一路径返回 404；若前端代理自己处理了 404，则差异可能被掩盖。
- Context 泄露：请求未匹配任何 context（根应用未部署，或使用了未在 `virtualHosts` 中列出的 Host）。
- webapps 目录泄露：未配置根应用且默认静态目录浏览开启。

## 利用步骤

1. 发送任意请求，读取响应 `Server` 头中的 Jetty 版本；再请求不存在的路径，读取 404 页 `Powered by Jetty://` 后的版本。
2. 对同一 URL 分别附加 `;test`，对比 Jetty（200/应用页）与 Nginx（404）的响应差异，确认中间件。
3. 用不在 `virtualHosts` 列表中的 `Host`（如 `Host: 127.0.0.1`、随机域名）请求根路径，观察 404 页的 `Contexts known to this server are` 表格，收集 context path 与 display name。
4. 若响应出现 `webapps` 目录列表，记录已部署应用名与路径。
5. 用收集到的 context 路径/版本进入后续攻击（CVE 选择、后台爆破、上传点定位）。

## PoC

```http
GET /webadmin/index.action;test HTTP/1.1
Host: target
```

Jetty 响应（截图）：

```http
HTTP/1.1 200 OK
Server: Jetty(9.4.21.v20190926)
```

未匹配 Host 的 404 页（截图内容）：

```text
Error 404 - Not Found.
No context on this server matched or handled this request.
Contexts known to this server are:
Context Path | Display Name | Status | LifeCycle
/test        | test         | Available | STARTED
/            | Simple Web Application | Available | STARTED
/demo-simple | Simple Web Application | Available | STARTED
```

## 变体与关联

- 变体：`;` 路径参数也可绕过按字面量匹配的前端 ACL（见 [[web-java-component-jetty-parser-differential-waf-bypass-pathparam-multipart]]），识别与绕过是同一行为的不同用途。
- 变体：版本信息也可从 404 页的 `Powered by Jetty://`、静态资源 `Last-Modified`/默认错误页样式推断；若 Server 头被隐藏，404 页仍可能泄露。
- 关联：[[web-java-component-jetty-webinf-protection-bypass-cve-2021-28164-28169-34429]]（识别版本后选择 WEB-INF 绕过 payload）。
- 边界：反向代理可能统一改写 `Server` 头与错误页；Jetty 11 的 context 列表只在未匹配 context 时出现，匹配到根应用时不会泄露；生产环境若自定义 ErrorHandler 则不成立。

## 检测与防御

- 防御：关闭版本输出（`HttpConfiguration#setSendServerVersion(false)` 去掉 `Server` 头；404 页的 `Powered by Jetty://` 版本串用自定义 ErrorHandler/DefaultHandler 错误页替换），关闭 context 列表（`DefaultHandler#setShowContexts(false)`）与 `webapps` 目录浏览（DefaultServlet `dirAllowed=false`）。
- 防御：为所有请求配置默认虚拟主机/根 context，避免未匹配 Host 落到默认错误页；前置代理统一返回自有 404。
- 检测：监控访问日志中出现 `;` 路径参数探测、异常 Host 头（`127.0.0.1`、随机域名）、对不存在 context 的枚举请求。
- 加固：隐藏 `Server` 头、避免在错误页暴露内部路径与版本，减少攻击者的信息优势。
