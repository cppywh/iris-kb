---
id: web-generic-file-upload-filename-trailing-slash-waf-extension-bypass
title: 上传文件名尾部斜杠 `a.jsp/` 绕过 WAF 后缀检测：WAF 视为非 jsp，后端规范化后按 a.jsp 落盘
type: scenario
domain: web
path: web/generic/file-upload
technique: filename-trailing-slash-extension-bypass
aliases:
- filename a.jsp/ 绕过
- 文件名后加斜杠绕过
- 文件名尾斜杠
- WAF 后缀检测绕过 斜杠
- 玄武盾 上传绕过
tags:
- web
- file-upload
- waf-bypass
- xuanwudun
- filename
- extension-bypass
- path-normalization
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
  verified_at: '2026-11-15T11:07:45+08:00'
  notes: 已对照原文全文与 10 图核对：图04 filename="a.jsp/" 上传返回 200，响应 JSON oldFileName=a.jsp、newFileName=时间戳.jsp；图08 另一实例响应 path 为 /files/ZXWXT/2022-05-13/1652421708838638.jsp，证明尾斜杠被后端规范化丢弃后按 .jsp 落盘。卡内原理/步骤/PoC 与截图一致；原文未给出 WAF 侧具体实现，卡内为解析差异合理推断（confidence medium）。dedup：与重复 filename、filename/filePath 不一致、无点文件名等卡为 related 非同链；dup-scan 无本卡 pair。原文无版本信息，未设 affected_versions。未执行文中命令。
---

## 一句话结论

把 multipart 文件名写成 `filename="a.jsp/"`（末尾多一个 `/`），WAF 做后缀/正则判定时看到的不是 `.jsp`（以分隔符结尾，取扩展名为空或不匹配黑名单），而后端按路径语义规范化时丢弃尾部斜杠，最终仍以 `a.jsp` 落盘并被 JSP 容器解析，从而绕过上传后缀检测。

## 原理

- multipart 的 `filename` 是客户端可控字符串，本身不是路径，但后端在保存时往往把它当相对路径处理（`Paths.get(dir, filename)`、`new File(dir, filename)`、`StringUtils.cleanPath` 等），这些实现会规范化 `.`/`..`/尾部分隔符。
- WAF 通常直接对原始 filename 字符串做 `endsWith(".jsp")`、`lastIndexOf('.')` 取扩展名、正则 `\.[a-zA-Z0-9]+$` 等判断。`a.jsp/` 不满足 `.jsp$`，扩展名提取为空或 `/`，因此在黑名单/白名单外被放行。
- 后端规范化后 `a.jsp/` 变成 `a.jsp`（尾部 `/` 被去掉），写盘即 `a.jsp`；Tomcat 映射到 JSP servlet 后照常编译执行。
- 玄武盾场景实测：`Content-Disposition: form-data; name="filedata"; filename="a.jsp/"` 上传返回 200，响应 JSON 中 `oldFileName` 为 `a.jsp`、`newFileName` 为时间戳 `.jsp`，证明 WAF 放行且后端按 `.jsp` 落盘。
- 边界：取决于后端文件名规范化实现与 WAF 判断顺序；若后端拒绝含 `/` 的文件名、或 WAF 先规范化再匹配，则绕过失效。Windows 下尾部 `/` 与 `\` 可能表现不同。

## 触发条件

- 上传接口使用客户端 filename 落盘，且后端在保存前做路径 normalize（常见于 Java `Paths.get`/`File` 组合）。
- WAF 按原始 filename 字符串判断后缀，未做同等规范化。
- 攻击者可直接改包设置任意 filename。

## 利用步骤

1. 正常上传 `a.jsp`，确认被 WAF 拦截。
2. 改 filename 为 `a.jsp/`，body 为 JSP webshell 内容，Content-Type 可伪装为 `image/jpeg`。
3. 发送后确认响应 200 且返回的 `oldFileName`/`newFileName` 显示为 `.jsp`。
4. 访问时间戳命名的 `.jsp` 文件验证解析执行。

PoC：

```http
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary97qgBsj23iBVZJLt

------WebKitFormBoundary97qgBsj23iBVZJLt
Content-Disposition: form-data; name="filedata"; filename="a.jsp/"
Content-Type: image/jpeg

<% ... webshell ... %>
------WebKitFormBoundary97qgBsj23iBVZJLt
Content-Disposition: form-data; name="organCode"

ZWXMT
------WebKitFormBoundary97qgBsj23iBVZJLt--
```

## 变体与关联

- 同属“文件名解析差异”家族：无点文件名（`filename="jsp"` 被当扩展名）、问号拆分后缀（`a?s?p?x`）、固定长度截断、文件名与 `filePath` 参数不一致、文件名尾点等，见 `web-generic-file-upload-dotless-filename-extension-waf-bypass`、`web-generic-file-upload-question-mark-filename-sanitize-waf-aspx-bypass`、`web-generic-file-upload-filename-filepath-parameter-mismatch`。
- 本篇在文件名上使用尾斜杠，后端 normalize 后恢复 `.jsp`，可与 boundary 空白畸变、unicode/cp037 内容编码叠加使用。
- 变体：尾部加多个 `/`、`/.`、`/./`，或 Windows 下的 `a.jsp\`，观察 WAF 与后端规范化差异。

## 检测与防御

- 后端不要直接使用客户端 filename 落盘：服务端生成随机名 + 白名单后缀，先规范化再校验，拒绝含路径分隔符的文件名。
- WAF 侧对 filename 做与后端一致的规范化（去尾部 `/`、`\`、`.`、路径穿越）后再判后缀，无法规范化则拒绝。
- 上传目录关闭脚本解析；监控 filename 含尾部斜杠/点或 path 结构的上传请求。
