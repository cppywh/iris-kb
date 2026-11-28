---
id: web-generic-file-upload-multipart-quoted-subtype-content-type-bypass
title: Content-Type 子类型加引号绕过上传拦截：multipart/"form-data" 不被规则命中，Tomcat 仍按 multipart 解析
type: scenario
domain: web
path: web/generic/file-upload
technique: multipart-quoted-subtype-parser-differential
aliases:
- multipart/"form-data" 绕过
- Content-Type 加引号绕过
- multipart 子类型引号
- 上传 Content-Type 变形
- MIME 解析差异上传绕过
- Apache 拒绝 multipart/form-data
tags:
- web
- file-upload
- content-type
- parser-differential
- waf-bypass
- tomcat
- multipart
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V771
  verified_at: '2026-11-14T17:30:53+08:00'
  notes: '已对照原文与图5-9核对：图6 README 为 apache-tomcat-8.5.70 webapps/test；图7 Content-Type: multipart/"form-data" 请求返回 uploadfileFlag DASCTF{407a...}；图9 multipart/; 同样通过。已修正过度表述：原文上传内容为字符串 miaotony，未展示 JSP 访问执行，卡内改为“接收/上传成功并返回 flag（未验证执行）”。dedup 候选（Content-Type 双头、filename 信任、RFC2231 截断、非标准 filename 头）均非同链；dup-scan 无 pair。未复跑；无 sources/source_url。'
---

## 一句话结论

当上传接口前面的拦截层（Apache 规则、Servlet Filter 或 WAF）按完整字面值拒绝 `Content-Type: multipart/form-data` 时，把媒体类型写成 `multipart/"form-data"; boundary=...`（甚至只剩 `multipart/;`）即可不命中规则，而后端 Tomcat/Servlet 的 multipart 解析仍把请求当作文件上传处理，成功接收 `filename="bypass.jsp"` 的文件并返回 flag（原文未展示访问执行）。

## 原理

- HTTP 的 `Content-Type` 由 `type/subtype` 与参数组成（RFC 2045/7231）。很多拦截实现是字符串/正则匹配，例如拒绝 `Content-Type` 以 `multipart/form-data` 开头或相等；它们并不按 MIME 语法解析。
- 媒体类型语法本身允许一定的宽松/引号形式：把子类型写成带引号的 `"form-data"`，或在斜杠后直接跟 `;`（空子类型），字面串不再是 `multipart/form-data`，规则不命中。
- 后端容器的 multipart 解析器（原文为 Tomcat 8.5.70 承载的 Servlet）对 Content-Type 的判断更宽松：只按 `multipart/` 前缀/分段解析，或忽略引号后仍识别为 multipart，于是继续按 boundary 解析 body，把 `filename="bypass.jsp"` 的文件接收/写入上传目录（原文只验证上传成功并返回 flag，未展示访问执行）。
- 本质是“前置检查”和“实际解析”使用了不同的 MIME 解析实现：前置按字符串，后端按（宽松的）语法。二者对同一个头部的理解不一致，形成 parser differential。
- 原文验证不止引号一种写法：`multipart/"form-data"` 与 `multipart/;` 都能通过，说明只要不出现完整 `multipart/form-data` 字面量且保留 `multipart/` 前缀即可；说明拦截是字面匹配，而 Tomcat 宽容解析。

## 触发条件

- 上传请求的 Content-Type 被前置层按字面值/简单正则拦截，而应用本身允许上传（未在业务层做严格 MIME 校验）。
- 后端为 Tomcat/Servlet 等对 Content-Type 解析较宽松的容器，能接受带引号或空子类型的 multipart。
- 上传内容能落到可访问目录（原文仅验证 JSP 文件名被接收并返回 flag；若目标允许脚本解析则可进一步 getshell）。

## 利用步骤

1. 正常上传一个文件，确认被拦截，记录拦截提示（如提示拒绝 `multipart/form-data`）。
2. 在 Burp 中保留 multipart body 与 boundary 不变，只修改请求头：
   `Content-Type: multipart/"form-data"; boundary=----WebKitFormBoundary...`
3. 再次上传 JSP/脚本文件；若返回成功，访问上传后的路径验证解析执行。
4. 若引号形式失败，尝试 `multipart/;`、`multipart/form-data ;`、大小写变化、重复 Content-Type 头等变体（不同实现容忍度不同）。
5. 成功后用最小 webshell（如 `<% out.println("ok"); %>`）验证，再按授权范围利用。

## PoC

```http
POST /ctf/hello-servlet HTTP/1.1
Host: target.example.com
Content-Type: multipart/"form-data"; boundary=----WebKitFormBoundary3oAve6BcRBg213uo
Content-Length: 212

------WebKitFormBoundary3oAve6BcRBg213uo
Content-Disposition: form-data; name="uploadfile"; filename="bypass.jsp"
Content-Type: application/octet-stream

<% out.println("pwned"); %>
------WebKitFormBoundary3oAve6BcRBg213uo--
```

原文实测该请求绕过拦截并上传成功、接口直接返回 flag（原文上传内容为字符串 `miaotony`，未验证 JSP 执行；上图 PoC 中为通用 webshell 示例）；赛后复测 `multipart/;` 同样可过（只要不出现完整的 `multipart/form-data`）。

## 变体与关联

- 变体：`multipart/;`、子类型加空格/制表符、引号只包一半（`multipart/form-"data"`）、`Content-Type` 大小写混用；核心是保持后端可解析、前置不命中。
- 变体：重复 Content-Type 头让前置与后端各取一个（与 [[web-generic-sqli-content-type-dual-header-waf-bypass]] 同族）。
- 关联：[[web-generic-sqli-waf-multipart-parser-differential-bypass]]（boundary/Content-Type 解析差异导致 WAF 与后端不一致）、[[web-generic-file-upload-safeline-multipart-filename-parser-differential]]（multipart 内部字段解析差异）。
- 关联：[[web-generic-file-upload-jsp-multi-encoding-pageencoding-waf-bypass]]（JSP 内容编码层的上传绕过）。

## 检测与防御

- 防御：前置层用标准 MIME 解析库提取 type/subtype 后做规范化比较，不要字符串匹配；拒绝子类型带引号/为空等非标准形式。
- 防御：后端业务层再次校验 Content-Type，并配合扩展名/内容/魔数白名单；上传目录禁止脚本执行（Tomcat 中将上传目录配置为不可执行或存对象存储）。
- 防御：上传文件重命名为随机名并剥离原扩展名，禁止 JSP/PHP 等可执行后缀。
- 检测：请求头出现 `multipart/"`、`multipart/;`、异常引号/空格等变形；同一接口短时间出现被拦截后的 Content-Type 变体；上传目录新增脚本文件。
