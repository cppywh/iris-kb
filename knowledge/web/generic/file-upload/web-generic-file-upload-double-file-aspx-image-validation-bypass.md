---
id: web-generic-file-upload-double-file-aspx-image-validation-bypass
title: ASP.NET 双文件上传绕过图片校验：同时提交 aspx 木马与 jpg，只校验图片但两个文件都落盘 getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: double-file-upload-aspx-image-validation-bypass
aliases:
- 双文件上传绕过
- aspx+jpg 双文件
- 两个 file part 上传
- ASP.NET Web API Help Page 枚举上传接口
- UpLoadImgToNews 绕过
- 图片校验只查一个文件
tags:
- web
- dotnet
- aspnet
- file-upload
- aspx
- webshell
- double-file
- help-page
- iis
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V807
  verified_at: '2026-11-15T07:50:27+08:00'
  notes: 已对照原文及 19 图核对：img12 单文件 test11.aspx 提交 UpLoadImgToNews 返回 {"error":"文件不是图片，上传失败"}，img13 单 jpg 返回 /upload/20220907/hha.jpg，img14 双文件(aspx+jpg, name 均为空)仍返回 hha.jpg 路径，img15 访问 /upload/20220907/test11.aspx 返回 Hello World，与卡片一句话结论/利用步骤/PoC 完全一致；img10 ImgFormUpload 单 aspx 成功返回 20220907114631test11.aspx 属另一接口，卡片未混淆；img18 /api/Files/PostFiles JSON data 返回 /upload/file/2022-09-07/<时间戳>/test11.aspx、img19 蚁剑连接 whoami=iis apppool\api 亦与卡片描述一致。原文未给组件受影响版本（IIS 8.5/ASP.NET 4.0.30319 为目标环境），不设 affected_versions。未验证点：未实机复现，PoC 中 jpg 二进制以占位符表示。dedup 除自身外均为 related（单文件无校验、ContentType 绕过、重复 filename），非同链。
---

## 一句话结论

上传接口对单文件提交 `.aspx` 会返回「文件不是图片，上传失败」，但把 `.aspx` 木马和一张正常 `.jpg` 作为同一个 multipart 请求的两个文件一起提交时，服务端只对图片做校验并只返回图片路径，却把两个文件都保存进同一个上传目录；访问响应中图片所在目录下的 `.aspx` 即可执行，形成双文件上传绕过 getshell。

## 原理

- **校验对象与落盘对象不一致**：ASP.NET 等框架的上传处理器通常遍历 `Request.Files`（或等价的 multipart part 列表）。老代码常写成「取某一个 part 做图片类型/扩展名校验，然后遍历所有 part 逐个 `SaveAs`」，或「只把最后一个（或第一个）文件当作业务文件校验并返回路径，其他 part 一并保存」。只要校验的 part 与真正落盘的 part 不是同一个，攻击者就能用「恶意脚本 + 合法图片」两件套让校验通过、脚本落盘。
- **为什么响应看起来正常**：业务接口只需要一张图片，返回 `/upload/20220907/hha.jpg` 这类路径；`.aspx` 的落盘路径不返回，但保存目录与图片相同（或可由图片路径推导），且文件名保留原始名或被时间戳重命名，可访问。
- **前置的接口发现**：ASP.NET Web API 自动生成的 Help Page（常见 `/Help`、`/api/help`）会列出所有路由与参数，即使描述为空也能看到 `ImgFormUpload`、`ImgBasicUpload`、`UpLoadImgToNews`、`api/Files/PostFiles` 这类上传接口；帮助页和上传接口往往都未鉴权，构造 multipart 即可直接调用。也可用 FOFA 等空间测绘按 `"Web API " && icon_hash="..."` 批量找同款资产。
- **路径推导**：响应可能只给新文件名（如 `20220907114631test11.aspx`）不给目录，可 fuzz 常见目录（`UpLoadFiles/`、`upload/YYYYMMDD/` 等）定位；有的接口直接在 JSON `data` 中返回完整路径。
- **危害**：`.aspx` 被 IIS 当脚本解析，获得 Web 服务器权限（常见 `iis apppool\xxx`），可进一步提权、横向。
- **边界**：服务端若对每个 part 都校验、或只保存通过校验的文件、或上传目录禁止脚本解析，则双文件无效；接口有鉴权时需先获取有效会话/Token。

## 触发条件

- 目标为 ASP.NET/IIS，存在可访问的 Web API Help Page，暴露上传接口及调用方式。
- 上传接口未鉴权或可绕过鉴权，且服务端只校验其中一个文件的类型/扩展名，却保存全部 multipart 文件。
- 上传目录位于 Web 根下且允许 `.aspx` 脚本执行（默认 IIS 常见）。
- 攻击者能构造合法 multipart 请求（Postman/Burp/脚本均可）。

## 利用步骤

1. 访问 `/Help` 或 `/api/help`，在帮助页搜索 `upload`、`file`、`上传` 等关键字，记录上传接口路由（如 `POST /xxx/UpLoadImgToNews`、`POST /api/Files/PostFiles`）与响应格式。
2. 先用单个 `.aspx` 文件调用图片上传接口，确认返回「文件不是图片」之类的拒绝信息；再用单个 `.jpg` 确认接口可用并记录返回路径。
3. 构造双文件 multipart：第一个 part 为 `.aspx` 木马（文件名如 `test11.aspx`，`Content-Type: application/octet-stream`），第二个 part 为合法 `.jpg`。
4. 发送后响应通常返回图片路径（如 `/upload/20220907/hha.jpg`）；据上传目录规律推导/爆破木马路径（同目录 + 原文件名，或响应中泄露的重命名文件名）。
5. 访问木马（如 `/upload/20220907/test11.aspx`），确认脚本执行；随后替换为功能更全的 WebShell 并做后续提权/横向。

## PoC

单文件 aspx 被拒：

```http
POST /xxxx/UpLoadImgToNews HTTP/1.1
Content-Type: multipart/form-data; boundary=----b

------b
Content-Disposition: form-data; name=""; filename="test11.aspx"
Content-Type: application/octet-stream

<% response.write ("Hello World")%>
------b--
```

响应：`{"error":"文件不是图片，上传失败"}`

双文件绕过（aspx + jpg）：

```http
POST /xxxxx/UpLoadImgToNews HTTP/1.1
Content-Type: multipart/form-data; boundary=----b2

------b2
Content-Disposition: form-data; name=""; filename="test11.aspx"
Content-Type: application/octet-stream

<% response.write ("Hello World")%>
------b2
Content-Disposition: form-data; name=""; filename="hha.jpg"
Content-Type: image/jpeg

<合法 JPEG 二进制>
------b2--
```

响应：`"/upload/20220907/hha.jpg"`；随后访问 `http://target/upload/20220907/test11.aspx` 返回 `Hello World`，证明木马已落盘并被解析。

另一个返回完整路径的接口示例：`POST /api/Files/PostFiles` 的 JSON 响应 `data` 中直接给出 `.../upload/file/2022-09-07/<时间戳>/test11.aspx`，可直接连接。

## 变体与关联

- [[web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass]]：那张卡是在同一 part 内重复 `Content-Disposition`/filename 让 WAF 取 `.txt`、后端落 `.aspx`；本卡是两个独立文件 part，服务端只校验其中一个，属于校验/落盘对象不一致。
- [[web-generic-file-upload-dotnet-uploadpicture-aspx-webshell]]、[[web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path]]：均为 .NET 上传接口无扩展名校验或未鉴权，可作对照；本卡的关键是「单文件被拒、双文件通过」的绕过。
- [[web-generic-file-upload-safeline-multipart-filename-parser-differential]]：multipart 解析差异类绕过，可组合使用。
- 若接口用 `Request.Files[0]` 校验但 `SaveAs` 遍历全部，优先尝试恶意文件放第 1、图片放第 2（或反之），按实现调整顺序。

## 检测与防御

- **逐 part 校验**：对每个上传文件单独做扩展名白名单、MIME/文件头校验与重命名，只保存通过校验的文件；不要把「取一个文件校验」与「遍历保存」混用。
- **目录与解析隔离**：上传目录移出 Web 根或禁止脚本执行（IIS 处理程序映射移除 `.aspx`），文件随机命名并记录映射。
- **鉴权与暴露面**：Help Page 与上传接口加统一鉴权；生产环境关闭 Help Page 或限制访问来源。
- **检测**：监控同一 multipart 请求包含多个文件且其中一个为脚本后缀、上传目录出现 `.aspx/.ashx/.asmx` 新文件、以及 Help Page/上传接口的异常访问；对响应返回图片路径但同目录出现脚本文件的组合重点告警。
- **响应**：确认落盘 WebShell 后隔离主机、排查同目录其他文件与 IIS 日志中的访问/连接，再检查提权与横向痕迹。
