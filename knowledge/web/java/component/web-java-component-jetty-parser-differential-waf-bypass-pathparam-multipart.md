---
id: web-java-component-jetty-parser-differential-waf-bypass-pathparam-multipart
title: Jetty 解析差异绕 WAF/前置代理：分号路径参数放行、multipart _charset_ 编码、boundary 分号截断、参数名反斜杠清除
type: scenario
domain: web
path: web/java/component
technique: jetty-parser-differential-waf-bypass
aliases:
- Jetty 绕 WAF
- Jetty 分号路径绕过
- multipart _charset_ ibm037
- boundary 分号截断
- Jetty 反斜杠参数名
- Jetty path parameter bypass
tags:
- java
- jetty
- waf-bypass
- path-parameter
- multipart
- charset
- boundary
- parser-differential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V799
  verified_at: '2026-11-15T04:52:34+08:00'
  notes: 已对照原文与33图核对：/adminURL/ 403 而 /adminURL;aaa/ 进入 Admin panel（图29）、multipart _charset_=ibm037 解码 /etc/passwd（图30，字节 61 85 a3 83 61 97 81 a2 a2 a6 84）、boundary 分号截断后 test=PTSWARM（图32）、参数名反斜杠清除还原 <svg/onload=alert()>（图33）均与卡一致。修正：把 ibm037 说明改为实际字节解释（原描述把斜杠说成非 ASCII 不准确），并将 XSS 响应示例由 <svg onload 改为截图中的 <svg/onload。原文称该节引自公开研究未本地复现，卡已标注 confidence medium。未验证点：未在本机搭建 Nginx/Jetty 环境复现四个变体。
---

## 一句话结论

Jetty 对 URL 和多部分表单的解析与前置 Nginx/WAF 存在差异，可用于绕过访问控制与关键字过滤：`/adminURL;random/` 不匹配 Nginx 的 `/adminURL/` 规则但被 Jetty 去掉 `;` 参数后正常路由；multipart 请求中的 `_charset_` 字段可让 Jetty 用 `ibm037` 等编码解码后续参数，从而让 `/etc/passwd` 不再以含 `/` 的 ASCII 明文出现、绕过 WAF；multipart boundary 中的 `;` 之后内容被 Jetty 忽略；参数名里的反斜杠被 Jetty 清除，可把 `<\svg/onload=...>` 还原成 XSS 载荷。

## 原理

- **分号路径参数**：Jetty 把 URL 中 `;` 之后的部分当作路径参数（path parameter），匹配 servlet 时忽略它；Nginx 的 `location ~ /adminURL/` 只看字面量，`/adminURL;random/` 不含 `/adminURL/` 子串，因此不触发 deny 规则，请求被原样转发到 Jetty，Jetty 去掉 `;random` 后访问 `/adminURL/`，实现前端 ACL 绕过。截图对比：直接访问 403 Forbidden，`/adminURL;aaa/` 返回 Admin panel。
- **multipart `_charset_`**：Jetty 的 multipart 解析器识别名为 `_charset_` 的普通字段，并用其值作为后续字段的字符编码。把 `filename` 字段的值用 `ibm037` 编码（`/etc/passwd` 的 ibm037 字节为 `61 85 a3 83 61 97 81 a2 a2 a6 84`：`/` 编成 ASCII `a`（0x61），其余字母编成非 ASCII 字节，Burp 中显示为乱码串），WAF 按 UTF-8/ASCII 看不到 `/`，Jetty 按 ibm037 解码回 `/etc/passwd`，从而穿过「参数中禁止 `/`」的规则去读文件。前提是目标应用启用 multipart 处理（有文件上传功能）。
- **boundary 分号截断**：Jetty 解析 `Content-Type: multipart/form-data; boundary=----asd;AnyRandomSymbols` 时，boundary 只取到第一个 `;` 为止（`----asd`），后面的 `;AnyRandomSymbols` 被忽略；WAF 若按完整 boundary 匹配分片，会看到与 Jetty 不同的报文结构，可借机隐藏恶意字段。截图显示 `test=PTSWARM` 正常解析。
- **参数名反斜杠清除**：Jetty 从 multipart 的 `Content-Disposition: form-data; name="..."` 提取参数名时会删除反斜杠（`\[any]` → `[any]`）。把 `<\svg/onload=alert(\)>` 写成 `<\sv\g/on\l\o\a\d\=\a\l\e\r\t(\)>`，WAF 关键字匹配看不到 `<svg onload`，Jetty 还原后应用把参数名/值回显即触发 XSS（截图响应为 `<svg/onload=alert()>=PTSWARM`）。
- **共性**：这些不是单个 CVE，而是 Jetty 的解析宽容性/方言行为；危害取决于前端过滤器与后端 Jetty 的解析差异，以及应用是否存在可被绕过的 ACL、文件读取或 XSS sink。

## 触发条件

- Jetty 部署在 Nginx/WAF 等前置代理之后，且访问控制/过滤规则基于代理自己的解析，未对路径与 multipart 做规范化。
- 分号路径变体：受保护路径形如 `/adminURL/`，规则按字面量匹配；Jetty 正常路由去掉 `;` 后的路径。
- `_charset_` 变体：目标应用有 multipart 处理（文件上传/表单），且漏洞点是「参数值中禁止 `/`」这类字符过滤；字符集需 Jetty/目标 JVM 支持（ibm037 为 JDK 内置字符集）。
- boundary/反斜杠变体：WAF 对 multipart 的 boundary 与参数名解析方式与 Jetty 不同；应用存在回显参数名/值的 sink。

## 利用步骤

1. 确认前置代理规则与后端 Jetty 版本；构造 `/adminURL;任意串/` 请求，观察是否绕过 403 访问到 Admin 页面。
2. 对带 WAF 的 multipart 文件读取点，添加 `_charset_` 字段值 `ibm037`，把含 `/` 的参数（如 `filename`）按 ibm037 编码后提交，观察是否读出 `/etc/passwd`。
3. 构造 `boundary=----asd;AnyRandomSymbols` 的分片请求，确认 Jetty 仍按 `----asd` 解析、参数正常到达应用。
4. 在 multipart 参数名中加入反斜杠混淆 XSS 关键字，确认应用回显后浏览器解析为标签/事件。
5. 视目标规则组合使用（例如先分号绕过路由 ACL，再用 charset 绕过参数过滤）。

## PoC

```http
GET /adminURL;aaa/ HTTP/1.1
Host: target
```

```http
POST /demo-jsp/readFile.jsp HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----asd
Content-Length: 161

------asd
Content-Disposition: form-data; name="_charset_"

ibm037
------asd
Content-Disposition: form-data; name="filename"

a.Jna-ŦŦŶŊ
------asd--
```

（上方乱码串为 `/etc/passwd` 的 ibm037 字节在 Burp 中的显示示意，实际以字节 `61 85 a3 83 61 97 81 a2 a2 a6 84` 为准；服务端按 ibm037 解码为 `/etc/passwd`。）

```http
POST /demo-jsp/dump.jsp HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----asd;AnyRandomSymbols
Content-Length: 80

------asd
Content-Disposition: form-data; name="test"

PTSWARM
------asd--
```

```http
POST /demo-jsp/dump.jsp HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryqlBMQ74PsVIJYQ4
Content-Length: 178

------WebKitFormBoundaryqlBMQ74PsVIJYQ4
Content-Disposition: form-data; name="<\sv\g/on\l\o\a\d\=\a\l\e\r\t(\)"

PTSWARM
------WebKitFormBoundaryqlBMQ74PsVIJYQ4--
```

## 变体与关联

- 变体：分号路径也可用于 Jetty 指纹识别（`/x;test` 返回 200 而 Nginx 返回 404），同一行为在 [[web-java-component-jetty-fingerprint-context-disclosure]] 中作为识别手段。
- 变体：`_charset_` 可换成 UTF-16、GBK 等 WAF 不易识别的编码；能否成功取决于目标 JVM 字符集与 WAF 解码策略。
- 变体：boundary 的 `;` 参数在 RFC 中可带其它属性，Jetty 只取分号前部分；也可结合 CRLF/空白变体。
- 关联：[[web-java-component-jetty-uriutil-canonicalpath-double-slash-bypass]]（Jetty 路径归一化差异的另一利用）、[[web-generic-http-smuggling-jetty-http09-double-cl-chunk-size-truncation]]（解析差异导致请求走私）。
- 边界：原文明确说明该节内容引自公开研究、未在本地搭建环境复现；截图来自该研究。分号路径绕过只对「按字面量/正则且不规范化路径参数」的前端规则有效；现代 Nginx/WAF 若先规范化路径则可能失效。

## 检测与防御

- 防御：前置代理/ WAF 对 URL 路径先剥离 `;` 参数并规范化后再匹配 ACL；对 multipart 按 RFC 完整解析，限制 `_charset_` 只允许 UTF-8，拒绝非预期字符集。
- 防御：拒绝 boundary 中出现 `;` 后接额外内容的请求，或在代理层重建 multipart 报文；对参数名中的反斜杠/控制字符做拒绝或统一转义。
- 检测：访问日志中出现 `;` 路径参数访问受保护目录、`_charset_=ibm037` 等非常规字符集、boundary 含分号属性、参数名含反斜杠的请求；对 403 与 200 的路径变体做关联告警。
- 加固：Nginx 规则改为同时匹配 `;` 形式（如 `location ~ /adminURL(;|/)`），或在应用层做二次鉴权，不依赖路径字面量。
