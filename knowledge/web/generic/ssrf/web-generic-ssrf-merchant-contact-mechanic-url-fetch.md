---
id: web-generic-ssrf-merchant-contact-mechanic-url-fetch
title: 商户联系接口 mechanic_api 参数全响应 SSRF：服务端抓取任意 URL 并把响应回显
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-merchant-contact-url-fetch-response-echo
aliases:
- mechanic_api SSRF
- 联系商户 SSRF
- crAPI SSRF
- 全响应 SSRF
- 服务端 URL 抓取回显
tags:
- web
- ssrf
- api
- json
- url-fetch
- response-echo
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:08:56+08:00'
  notes: 已对照原文与全部25张截图核对：图06 POST /workshop/api/merchant/contact_mechanic 请求体 mechanic_api=http://www.baidu.com，响应 response_from_mechanic_api 为百度首页 HTML、status=200，与卡一致；repeat_request_if_failed/number_of_repeats 字段亦一致。未验证点：内网/云元数据利用为同参数外推，原文仅演示外网URL回显，未实际复现；原文无组件受影响版本。PoC 中 problem_details 取占位值 test（原文截图该值乱码不可辨），不影响利用。
---

## 一句话结论

商户联系接口把请求体中的 `mechanic_api` 字段当作回调地址，服务端直接请求该 URL 并把上游响应体放进 `response_from_mechanic_api` 原样返回；把地址改成任意内网或外部 URL，即可让服务器代发请求并读取完整响应，形成全响应 SSRF。

## 原理

- 该功能为「联系商户/维修工」，设计上由服务端请求外部 mechanic API 并汇总结果。URL 来自客户端提交的 `mechanic_api` 字段，服务端未做目标地址白名单校验。
- 服务端发起的是服务器视角的请求：可以访问 127.0.0.1、内网网段、云元数据地址等浏览器无法直达的目标，从而绕过网络边界。
- 接口把上游响应原文放入 `response_from_mechanic_api` 返回给客户端，属于有回显 SSRF，攻击者可以直接读取内网 HTTP 服务的响应内容（内部 API、管理面板、云元数据等）。
- 请求体中的 `repeat_request_if_failed`、`number_of_repeats` 控制失败重试，说明服务端按客户端参数循环请求，进一步确认请求目标完全由客户端控制。
- 原文把 URL 改为 `http://www.baidu.com`，响应中返回了百度首页 HTML，证明服务端抓取与回显链路真实可用；内网利用只是把同一参数换成内网地址。

## 触发条件

- 存在这类「客户端提交 URL，服务端抓取并返回内容」的 API（联系商户、Webhook 测试、URL 预览、导入等）。
- `mechanic_api` 等 URL 参数客户端可控，接口未限制协议与主机，未解析域名后拒绝内网/回环/元数据地址。
- 接口把上游响应体回显给调用者，或至少可通过状态码/长度/时间差判断请求结果。
- 攻击者能访问该接口（普通账号或未授权均可）。

## 利用步骤

1. 正常提交联系商户请求，抓包确认目标接口与 URL 字段（原文为 `POST /workshop/api/merchant/contact_mechanic` 的 `mechanic_api`）。
2. 将 URL 改为 `http://www.baidu.com`，确认响应 `response_from_mechanic_api` 中出现百度首页 HTML，`status` 为 200——服务端抓取与回显成立。
3. 逐个探测内网目标：`http://127.0.0.1:<port>/`、常见内网管理端口、`http://169.254.169.254/latest/meta-data/` 等云元数据路径。
4. 根据回显内容读取内部服务数据；无回显时用响应长度/耗时/状态码做盲探测。
5. 若目标只允许 HTTP 且需要绕过黑名单，尝试重定向、十进制/八进制 IP、IPv6 映射、DNS 重绑定等地址变形。

## PoC

```http
POST /workshop/api/merchant/contact_mechanic HTTP/1.1
Host: target
Authorization: Bearer <token>
Content-Type: application/json

{"mechanic_code":"TRAC_JHN","problem_details":"test","vin":"9ERFC80EFNK618710","mechanic_api":"http://www.baidu.com","repeat_request_if_failed":false,"number_of_repeats":1}
```

响应中 `response_from_mechanic_api` 为百度首页 HTML，`status` 为 200；把 `mechanic_api` 换成 `http://127.0.0.1:8080/` 或云元数据地址即可读取内网响应。

## 变体与关联

- 目标地址变形：十进制/十六进制 IP、`0.0.0.0`、IPv6 映射、DNS 重绑定、302 跳转到内网、URL 用户信息/路径拼接绕过，可参考 [[web-generic-ssrf-dns-rebinding-double-resolution-bypass]] 与 [[web-generic-ssrf-fragment-double-urlencode-allowlist-bypass]]。
- 内网目标可打内部管理面、未授权 API 或云元数据；云元数据读取路径见 [[cloud-metadata]]。
- 与 [[web-generic-ssrf-fe-proxyservletutil-url-echo]] 同类：都是 URL 参数直接请求并回显完整响应；本卡是商户联系业务的 JSON 字段入口。
- 若无回显，可退化为盲 SSRF 做端口/主机探测，见 [[web-generic-ssrf-feedback-image-url-fetch]]。

## 检测与防御

- 服务端抓取用户提交 URL 时使用域名/协议白名单（仅允许可信 mechanic 服务），禁止任意主机。
- 解析目标域名并拒绝私有网段、回环、链路本地与云元数据地址；禁用或逐跳校验重定向；限制响应大小与超时。
- 不要把上游响应原样回显给调用者；需要展示时只返回经过解析的白名单字段。
- 检测：`mechanic_api` 等 URL 字段指向内网地址、元数据地址或非业务域名；服务端出站连接出现异常目标；响应体包含内部服务特征。
