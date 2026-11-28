---
id: web-generic-ssrf-jspxcms-collect-fetch-url-response
title: jspxcms 采集接口 fetch_url.do 的 url 参数直接请求并回显：可读内网资源的 SSRF 代理
type: scenario
domain: web
path: web/generic/ssrf
technique: jspxcms-collect-fetch-url-ssrf-echo
aliases:
- jspxcms SSRF
- /cmspc/ext/collect/fetch_url.do
- Collect.fetchHtml
- HttpClient.execute SSRF
- 采集接口 URL 抓取
- ueditor catchimage SSRF
tags:
- java
- jspxcms
- ssrf
- httpclient
- cms
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:33:57+08:00'
  notes: 已对照原文与图21-29核对：CollectController 的 @RequestMapping("fetch_url.do") 方法 fetchUrl 直接 Collect.fetchHtml(URI.create(url), charset, userAgent)，Collect.fetchHtml 内 httpclient.execute 后 EntityUtils.toString，fetchUrl 末尾 Servlets.writeHtml 回显（图21-23/26）；图27 实测 POST /cmspc/ext/collect/fetch_url.do body url=http://localhost:4444，图25 python http.server 4444 收到 GET / 200，构成带回显 SSRF。原文第二处 UEditor catchimage source[] SSRF（图26-29）已有 cloud-metadata-ueditor-catchimage-aliyun-ram-credential 覆盖，卡内仅作关联说明，合理。核对时在触发条件补充控制器位于 com.jspxcms.ext.web.back 包通常需后台会话（staging 与 knowledge 同步）。dedup 除自身外均 related。原文未标注受影响版本，未设置 affected_versions。
---

## 一句话结论

jspxcms 采集模块的 `/cmspc/ext/collect/fetch_url.do` 接口接收 `url` 参数后直接调用 `Collect.fetchHtml(URI.create(url), charset, userAgent)`，内部用 Apache HttpClient 发起 GET 并把响应体通过 `Servlets.writeHtml` 原样写回：攻击者可让服务器请求任意内网地址/云元数据，并在响应中直接读到返回内容，构成带回显的 SSRF。

## 原理

- **参数直达 HTTP 客户端**：`CollectController` 的 `fetchUrl(String url, String charset, String userAgent, HttpServletResponse response)` 位于 `@RequestMapping("fetch_url.do")`，未做协议/域名/IP 白名单，直接 `Collect.fetchHtml(URI.create(url), charset, userAgent)`。
- **请求与回显**：`Collect.fetchHtml` 构造 `HttpGet(uri)` 并 `httpclient.execute(httpget)`，状态码 200 时用 `EntityUtils.toString(entity, charset)` 取出响应体，最后 `Servlets.writeHtml(response, source)` 写回攻击者的响应。于是攻击者既能发起请求，也能读到目标服务的响应内容，不只是盲探测。
- **为什么成立**：采集功能按设计需要抓取外部网页，天然具备服务器侧 HTTP 请求能力；代码信任了用户传入的 URL 完整形态（含内网 IP、localhost、file 之外的任意 http/https 目标），也没有限制端口与响应大小。请求由服务器发出，可绕过边界访问攻击者无法直连的内网与云元数据地址。
- **危害**：读取内网管理页面/API、云服务器元数据（临时凭据）、探测内网端口与服务；响应对攻击者可见时可用于内网资产测绘与凭据获取。

## 触发条件

- 目标暴露 jspxcms 采集模块的 `fetch_url.do` 接口（前端采集/采集规则功能；控制器位于 `com.jspxcms.ext.web.back` 包，通常需已登录后台），攻击者可访问并控制 `url`/`charset`/`userAgent`。
- 服务器可出网或可访问目标内网；接口不限制私网地址、非标准端口或重定向。
- 响应内容会写回给请求方（本例默认回显）。

## 利用步骤

1. 定位采集功能或直接请求 `POST /cmspc/ext/collect/fetch_url.do`，参数 `url=http://<测试地址>`，先请求自己控制的外部 HTTP 服务确认服务器发起请求。
2. 换成内网地址探测：`url=http://127.0.0.1:<port>/`、`url=http://<内网网段>/`，根据响应内容/错误信息判断服务存活与指纹。
3. 指向云元数据（如 `http://169.254.169.254/latest/meta-data/` 或对应云厂商路径）读取临时凭据；也可读取内网 API 的未授权数据。
4. 对无法直接访问的服务，利用该接口作为代理读取响应；若有重定向跟随，可尝试 302 到内网地址绕过简单校验。

## PoC

```http
POST /cmspc/ext/collect/fetch_url.do HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: JSESSIONID=<session>

url=http://localhost:4444
```

服务器会向 `localhost:4444` 发起 GET（原文用 `python3 -m http.server 4444` 收到请求），响应内容再写回 HTTP 响应。把 `url` 换成内网服务地址即可读取其响应。

原文另有一处 UEditor 的 SSRF：`POST /ueditor?action=catchimage`、`source[]=http://...`，由 `UploadControllerAbstract.ueditorCatchImage` 对 `source[]` 逐个 `new URL(src).openConnection()` 并读取内容；该 UEditor catchimage 原语已有专门卡片，见变体与关联。

## 变体与关联

- UEditor catchimage 抓图 SSRF 的通用利用（含云元数据）见 [[cloud-metadata-ueditor-catchimage-aliyun-ram-credential]]；本卡的第二处 SSRF 与之同原语。
- 其它「URL 抓取接口直接回显」的 SSRF 案例见 [[web-generic-ssrf-lobechat-botmessage-attachment-fetchurl]]、[[web-generic-ssrf-langflow-api-request-url-component-ssrf]]。
- 若返回内容不回显，可用错误差异/时延做盲 SSRF，或结合 DNSLog 外带。

## 检测与防御

- **URL 白名单**：只允许业务必需的域名与协议（http/https），解析后校验目标 IP 不在私网/环回/链路本地/云元数据网段；禁止跟随或限制重定向。
- **网络隔离**：采集服务部署在受限出口的网络区域，阻断到内网与 169.254.169.254 的访问；云主机启用元数据访问加固（如 IMDSv2、限制跳数）。
- **接口权限与回显**：采集接口仅对管理员开放并鉴权；不要把抓取内容原样回显给调用方，限制响应大小。
- **检测**：请求 url 参数指向私网 IP/localhost/元数据地址时告警；监控服务器对外发起的异常内网扫描与元数据访问。
