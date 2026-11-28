---
id: web-generic-file-upload-dotless-filename-extension-waf-bypass
title: 无点文件名上传绕过：filename「jsp」被整体当作扩展名落成时间戳.jsp，WAF 看不到后缀
type: scenario
domain: web
path: web/generic/file-upload
technique: dotless-filename-extension-waf-bypass
aliases:
- 无后缀文件名上传
- 文件名无点当后缀
- filename 没有扩展名 绕过 WAF
- jsp 无点上传
- lastIndexOf 返回 -1 后缀
- 无点文件名 getshell
tags:
- web
- file-upload
- waf-bypass
- java
- jsp
- extension-bypass
- filename-parsing
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V781
  verified_at: '2026-11-14T20:39:42+08:00'
  notes: 已对照原文与全部43张截图核对：图38显示multipart filename=jsp（无点）、Content-Type text/html、正文${1+1}，响应链接upload/prize/1673610129780.jsp；图39访问该.jsp返回2，EL已执行；图40大段HTML注释填充后仍落盘.jsp；接口/zhsz/noSubjectPrizeAction!uploadProve与图33表单一致。已精修medium边界表述：图19的substring(lastIndexOf(.) )审计源码属第一阶段主站上传类，第二阶段OA泄露源码无class，无点→时间戳.jsp为第二阶段可观察行为，两者非同一代码版本，+1/split解释为推断。dedup五张related卡（尾空格黑名单、filename与filePath错位、直接.jsp、重命名策略、Spring UUID）均非同链，dup-scan无本篇pair；原文未标该上传点组件版本，不设affected_versions。未在本机复现
---

## 一句话结论

当上传后端按「最后一个点之后的字符串」取扩展名（常见写法 `filename.substring(filename.lastIndexOf(".")+1)` 或按 `.` split）且没有判断点是否存在时，传入**不含点**的 filename（如 `jsp`）会让整个文件名被当作扩展名，落盘为 `<时间戳>.jsp`；而 WAF/黑名单只按 multipart filename 的后缀拦截，无点即无可匹配后缀，于是同时绕过后缀校验与后缀解析逻辑，获得 JSP 执行。

## 原理

- **解析边界**：`lastIndexOf(".")` 在文件名无点时返回 -1。对 `substring(lastIndexOf(".")+1)`（或 `split("\\.")` 取最后一段）这类实现，`-1+1=0`，`substring(0)` 返回**整个文件名**，于是 `filename="jsp"` 被当作扩展名 `jsp`；开发者只考虑了「文件名一定有点」的正常输入，没处理 -1 边界。
- **另一种实现会抛异常**：若代码是 `substring(lastIndexOf("."))`（保留点），无点文件名会触发 `StringIndexOutOfBoundsException`。因此该手法只对「+1 / split / 取最后一段」类实现成立，审计时需区分两种写法。
- **WAF 的盲区**：硬件 WAF 对上传文件的典型规则是按 multipart `filename` 的扩展名做黑名单（`.jsp`、`.jspx` 等）。filename 没有点 → 没有后缀可匹配 → 请求直接放行；后端随后用同一字符串生成 `时间戳.jsp`。绕过根源是 WAF 与后端对同一字段的**解析差异**。
- **Content-Type 辅助**：把 multipart 的 `Content-Type` 设为 `text/html`（或图片类型），进一步让 WAF/业务认为文件无害；部分重命名逻辑还会参考 Content-Type 决定处理分支。
- **落盘可执行**：保存名为 `<时间戳>.jsp` 且位于 Web 可访问目录时，Tomcat 按 JSP 解析；先用 `${1+1}` 这类 EL 探针验证（响应输出 `2` 说明已编译执行，而非仅写入文件）。
- 原文第一阶段审计到的上传类源码写作 `extName = fileName.substring(fileName.lastIndexOf("."))`（保留点，无点会抛异常），而第二阶段翻新后的 OA 上传点（图38）实际观察到无点 filename → 时间戳.jsp 的行为；第二阶段泄露源码只有 JSP、缺 class，无法直接对照上传类，两者分属不同阶段/代码版本，由此推断线上实现属「+1 / split」类边界处理——卡片按可观察行为解释并标 medium。

## 触发条件

- 上传接口用「最后一个点后的内容」生成扩展名，且未判断 `lastIndexOf(".")` 是否为 -1。
- WAF/黑名单仅按 filename 后缀拦截，未结合内容、魔数与规范化后的完整文件名。
- 上传目录位于 Web 根且容器解析 JSP 等脚本后缀。
- 攻击者可控制 multipart 的 `filename` 与 `Content-Type`。

## 利用步骤

1. 先上传正常图片，观察服务端重命名规则（时间戳/UUID + 原后缀）与返回的访问路径。
2. 将 `filename` 改为无点值 `jsp`（或 `jspx`、`war`、`jspf`），`Content-Type` 改为 `text/html`，正文先放无害探针 `${1+1}`。
3. 若 WAF 仍拦截，区分是后缀层还是内容层：无点 filename 通常已过后缀层；被内容层拦（Connection reset/非法字符页）时再叠加内容绕过。
4. 从响应或上传目录找到 `<时间戳>.jsp`，浏览器访问；`${1+1}` 输出 `2` 即确认 JSP 已解析。
5. 换成功能马；若内容 WAF 拦截 Java 特征（原文连赋值都拦、EL 例外），用大段 HTML 注释等填充把恶意代码推出检测窗口（见关联卡），再配合免杀马通过主机 AV。

## PoC

```http
POST /zhsz/noSubjectPrizeAction!uploadProve HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="attach"; filename="jsp"
Content-Type: text/html

${1+1}
------X--
```

落盘结果形如 `upload/prize/1673610129780.jsp`，访问返回 `2`。

说明：按原文截图（filename 无点、Content-Type text/html、落盘时间戳.jsp、EL 求值成功）整理；原文两阶段代码不一致且第二阶段未取得上传类 class，未在本机复现。

## 变体与关联

- 变体：无点 filename 用 `jspx`/`jspf`/`war`；配合 `Content-Type` 冒充图片；有内容 WAF 时结合大体积填充（[[web-generic-file-upload-waf-junk-padding-aspx-content-bypass]]）。
- 与 [[web-generic-file-upload-spring-uuid-preserve-original-extension]] 的差异：该卡是「UUID 重命名但保留原始后缀」，要求 filename 带点；本卡利用无点边界让整个 filename 变成后缀，且 WAF 看到的是「无后缀」。
- 与 [[web-generic-file-upload-extension-zero-check]]（后端完全不校验后缀）差异：本卡是「有后缀解析但边界未处理 + WAF 过滤盲区」的组合。
- 关联：[[web-generic-file-upload-blacklist-double-write-bypass]]、[[web-generic-file-upload-content-type-trust-bypass]]、[[web-generic-file-upload-ai-first-1kb-scan-padding-htaccess-webshell]]（检测窗口类绕过）。

## 检测与防御

- 代码：解析扩展名前判断 `lastIndexOf(".")` 是否为 -1，拒绝无点文件名；用服务端白名单映射扩展名，禁止用客户端字符串拼接保存名；注意 `substring(lastIndexOf("."))` 与 `substring(lastIndexOf(".")+1)` 的差异。
- WAF：不要只按 multipart filename 后缀判断，应结合内容/魔数/完整 body；对无点、多点、大小写、双扩展名与 Content-Type 不一致统一规范化。
- 检测：上传请求 filename 无点但落盘为脚本后缀；上传目录新增 `<时间戳/UUID>.<jsp|jspx|war>`；访问该文件返回 EL/脚本输出；同来源请求的 Content-Type 与后缀不一致。
- 响应：删除落盘文件、排查同批上传的其他脚本、轮换上传目录与容器配置（上传目录禁止脚本解析、移出 Web 根）。
