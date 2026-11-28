---
id: web-generic-file-upload-xuanwudun-multipart-boundary-whitespace-bypass
title: 玄武盾 WAF multipart boundary 语法畸变绕过：等号前后空格或 0x09 制表符使 WAF 与后端解析不一致
type: scenario
domain: web
path: web/generic/file-upload
technique: multipart-boundary-whitespace-parser-differential-upload
aliases:
- boundary 等号前后空格绕过
- boundary 0x09 绕过
- boundary 制表符绕过
- multipart boundary 语法畸变
- 玄武盾 文件上传绕过
- WAF boundary 解析差异
tags:
- web
- file-upload
- waf-bypass
- xuanwudun
- multipart
- boundary
- parser-differential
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
  verified_at: '2026-11-15T11:07:43+08:00'
  notes: 已对照原文全文与 10 图核对：图01 Content-Type multipart/form-data; boundary = ----WebKit...（等号前后空格）返回 newFileName .jsp、oldFileName a.jsp；图02 Burp Hex 显示 boundary = 后 0x09 制表符（标题称等号前后 0x09）同样返回 .jsp。卡内 RFC 空白参数解析差异原理与 PoC 与截图一致；原文未解释 WAF 内部实现，卡内机理为合理推断且标注 confidence medium。dedup：与 filename/filepath 不一致、重复 filename、非标准 filename 行等卡均为 related 非同链；dup-scan 无本卡 pair。原文无产品版本信息，未设 affected_versions。未执行文中命令。
---

## 一句话结论

在 `Content-Type: multipart/form-data; boundary = ----WebKit...` 的等号前后插入空格（或 ASCII 0x09 制表符），RFC 允许而不少 WAF 的 boundary 参数解析器不能正确提取，导致 WAF 找不到或解析不了 multipart 分段、跳过文件内容/后缀检测；Tomcat 等后端按 RFC 去掉可选空白后正常取到 boundary 并完成上传，JSP webshell 得以落盘。

## 原理

- RFC 2045/2046 的 parameter 语法允许 `attribute = value` 中 `=` 两侧出现可选线性空白（LWSP），后端 multipart 解析器普遍会 trim 空白后取 boundary 值。
- 很多 WAF 自研的 Content-Type 解析只按紧凑形式 `boundary=value` 取串，遇到 `boundary = value`、`boundary\t=\tvalue` 时要么取不到 boundary，要么取到的值带前导空格/制表符，与实际 body 中的 `--boundary` 分隔符匹配失败。
- 结果是 WAF 无法按 multipart 重组 part，认为请求没有文件或无法解析，从而不做 filename/内容检测甚至直接放行；后端解析器仍按 body 中真实分隔符切分，文件名 `a.jsp` 与 JSP 内容原样落盘。
- 玄武盾场景实测：`boundary = ----WebKitFormBoundaryMJPuN1aHyzfAO2m3`（等号前后空格）与 `boundary =\t----WebKit...`（0x09）两种写法均返回 200，响应 JSON 中 `newFileName` 为 `.jsp`，证明上传成功且后端解析落地。
- 成立前提是 WAF 与后端对 Content-Type 参数的空白处理不一致；若 WAF 做 RFC 规范化后再检测、或直接按 body 中 `--` 前缀猜 boundary，则失效。

## 触发条件

- 目标上传接口为 multipart/form-data，前置 WAF（本文为玄武盾）且其 boundary 解析不兼容参数空白。
- 后端为 Tomcat/Java 等按 RFC 处理可选空白的 multipart 解析器。
- 攻击者可直接改包（Burp/脚本），不受前端 JS 限制。

## 利用步骤

1. 先按正常 multipart 上传 JSP，确认被 WAF 拦截（作为对照）。
2. 将 Content-Type 改为 `multipart/form-data; boundary = ----WebKitFormBoundaryMJPuN1aHyzfAO2m3`，body 分隔符仍使用 `------WebKitFormBoundaryMJPuN1aHyzfAO2m3`（不带空格），filename 用 `a.jsp`，发送。
3. 若空格变体仍被拦，改用在等号前后插入 0x09（Tab）的变体：`boundary\t=\t----WebKit...`，可用 Burp Hex 视图精确写入。
4. 观察响应 200 与返回的 `newFileName` 是否为 `.jsp`/时间戳 `.jsp`，再访问落盘路径验证解析。

PoC（请求行省略，body 一行示意）：

```http
Content-Type: multipart/form-data; boundary = ----WebKitFormBoundaryMJPuN1aHyzfAO2m3

------WebKitFormBoundaryMJPuN1aHyzfAO2m3
Content-Disposition: form-data; name="filedata"; filename="a.jsp"
Content-Type: image/jpeg

<% ... webshell ... %>
------WebKitFormBoundaryMJPuN1aHyzfAO2m3--
```

Tab 变体把 `boundary =` 替换为字节 `62 6f 75 6e 64 61 72 79 20 3d 09`（`boundary =\t`），必要时在 `=` 前也放 0x09。

## 变体与关联

- 同一思路的其他 multipart 解析差异：filename 引号/空格畸形（雷池卡 `web-generic-file-upload-safeline-multipart-filename-parser-differential`）、重复 file part、`filename*` 扩展参数；本卡是 boundary 参数层面的空白差异。
- boundary 分号截断（Jetty 解析差异卡）与多 boundary 定义（SQLi multipart 解析差异卡）是同一“WAF 取到的 boundary ≠ 后端取到的 boundary”家族的其他形态。
- 与 filename 尾斜杠、unicode/cp037 内容编码可叠加：先过 WAF，后端仍按正常文件名与内容落盘。

## 检测与防御

- WAF 侧按 RFC 2045/2046 完整解析 parameter，允许并正确 trim 空白，boundary 取不到或与 body 不匹配时按失败关闭（拒绝而非放行）。
- WAF 与后端共用同一规范化结果；对无法解析的 multipart 直接拒绝，不要“看不到文件就放行”。
- 后端上传目录禁止脚本解析、文件名服务端随机化并做后缀白名单，避免上传即 RCE。
- 监控含异常 Content-Type 空白/控制字符的上传请求（`boundary` 附近出现 0x09、多个连续空格）。
