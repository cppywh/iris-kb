---
id: web-generic-file-upload-unknown-http-method-waf-body-bypass
title: 畸形/非标准 HTTP 请求方法绕过 WAF multipart 上传检测：WAF 只查 POST，后端按路径照常处理上传
type: scenario
domain: web
path: web/generic/file-upload
technique: unknown-http-method-waf-upload-body-bypass
aliases:
- 畸形请求方法绕过
- 非标准 method 上传绕过
- adjspjsp 方法绕过
- WAF 只检测 POST
- 玄武盾 上传绕过
tags:
- web
- file-upload
- waf-bypass
- xuanwudun
- http-method
- parser-differential
- multipart
- jsp
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V812
  verified_at: '2026-11-15T11:07:47+08:00'
  notes: 已对照原文全文与 10 图核对：图05 请求行 "adjspjsp /plugins/upload/multiFileUpload.xhtml HTTP/1.1" 携带 multipart filename=a.jsp，服务端返回 200 且 newFileName=时间戳.jsp、oldFileName=a.jsp，非标准方法上传打通，与卡内 PoC 一致。卡内 WAF 按方法分策略、后端按 path 路由不校验方法的机理为合理推断（confidence medium），原文未展开。dedup：与 Shiro 非标准方法卡 sink 不同、与 multipart 解析差异卡机制不同，均为 related；dup-scan 无本卡 pair。原文无版本信息，未设 affected_versions。未执行文中命令。
---

## 一句话结论

把上传请求的请求行方法从 `POST` 改成任意非标准 token（如 `adjspjsp /plugins/upload/multiFileUpload.xhtml HTTP/1.1`），不少 WAF 只对 POST（或已知方法）的请求体做 multipart/文件检测，未知方法直接放行；而后端框架按 URI 路由到上传 handler 时并不严格校验方法，仍解析 multipart 并把 JSP 落盘，从而绕过 WAF 上传检测。

## 原理

- HTTP 请求行的方法字段是开放的 token，服务端应返回 501/405 处理未知方法，但很多 Java/框架路由（如按 path 匹配的 controller/servlet、或把未知方法当 POST 处理的旧实现）对方法不敏感，仍按路径分发并读取 body。
- WAF 的协议解析与检测规则常按方法建立：GET 查 URL 参数、POST 查 body；对非标准方法没有对应的 body 解析/检测策略，可能直接按“无 body”放行，或只做 URL 层检测。
- 攻击者发送 `adjspjsp <upload-path> HTTP/1.1` + 完整 multipart body（filename `a.jsp`、JSP 内容），WAF 未检查文件内容与后缀；后端仍把 `filedata` 当上传文件处理，响应返回 200 与 `newFileName` 时间戳 `.jsp`。
- 玄武盾场景实测：请求行 `adjspjsp /plugins/upload/multiFileUpload.xhtml HTTP/1.1`，响应 200，JSON 中 `newFileName` 为 `.jsp`，证明上传打通。
- 边界：依赖具体 WAF 规则与后端框架的方法处理；若前置代理/服务器拒绝未知方法（501/400）、或框架严格校验 POST，则无效。属协议解析差异类，环境相关。

## 触发条件

- 上传接口由按 path 路由的后端处理，未严格限制 HTTP 方法（或把未知方法等同 POST）。
- 前置 WAF 只对 POST/已知方法的 body 做上传内容与后缀检测。
- 攻击者可自定义请求行方法。

## 利用步骤

1. 正常 POST 上传 JSP，确认被 WAF 拦截。
2. 保持 URL、头部（Content-Type、Content-Length、Cookie 等）与 multipart body 不变，仅把请求行方法替换为任意非标准 token，如 `adjspjsp`。
3. 发送并观察响应；若返回 200 且包含上传成功/新文件名，访问落盘 JSP 验证。
4. 方法 token 可随机化（避免固定特征被规则覆盖），也可尝试 `GET`/`PUT`/`PATCH` 等已知但未被 WAF 覆盖 body 的方法作为对照。

PoC：

```http
adjspjsp /plugins/upload/multiFileUpload.xhtml HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary97qgBsj23iBVZJLt
Content-Length: 1517

------WebKitFormBoundary97qgBsj23iBVZJLt
Content-Disposition: form-data; name="filedata"; filename="a.jsp"
Content-Type: image/jpeg

<% ... webshell ... %>
------WebKitFormBoundary97qgBsj23iBVZJLt--
```

## 变体与关联

- 相同思路用于反序列化：非标准 HTTP 方法绕过安全产品对 rememberMe 的拦截（`web-java-framework-shiro-http-method-waf-bypass`），机制相同、sink 不同。
- 其他“WAF 不做 body 检查”的协议差异：未知 Transfer-Encoding 走私、Content-Type 切换、boundary 解析差异（本文章另两张卡）。
- 变体：方法大小写混写、超长方法、方法中带特殊字符（部分服务器按前缀匹配）；配合 chunked/CL 差异可进一步绕过。

## 检测与防御

- 前置代理/WAF 对所有方法的请求体执行同一套上传检测；无法识别的方法直接拒绝（405/501），不要仅放行。
- 后端上传接口显式校验方法为 POST，并校验 CSRF/认证。
- 监控请求行方法不在常见集合内的请求，尤其是 URI 指向上传接口且带 multipart Content-Type 的。
- 上传目录禁止脚本执行，作为兜底。
