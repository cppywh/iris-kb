---
id: web-generic-file-upload-dotnet-multipart-parser-differential-waf-bypass
title: .NET multipart 解析差异绕 WAF：Content-Type 用逗号与空白分隔 boundary、Content-Disposition 前缀垃圾仍可取 filename 保存 aspx
type: scenario
domain: web
path: web/generic/file-upload
technique: dotnet-multipart-parser-differential-upload-waf-bypass
aliases:
- dotnet 上传绕 WAF
- HttpMultipartContentTemplateParser 解析差异
- Content-Disposition filename 前缀干扰
- boundary 逗号分隔
- GetAttributeFromHeader
- ExtractValueFromContentDispositionHeader
tags:
- dotnet
- aspnet
- file-upload
- waf-bypass
- parser-differential
- multipart
- content-disposition
- source-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:21:24+08:00'
  notes: 已对照原文与10张图核对；FillInFilesCollection仅要求multipart/form-data开头、GetAttributeFromHeader分隔符判定、IsWhiteSpaceLatin1含\u00a0/\u0085、ParsePartHeaders按冒号分行、ExtractValueFromContentDispositionHeader三种name=查找与Trim，均与img02-09源码截图一致；img10构造请求与响应filename:11.aspx/保存路径回显一致。修正：关联卡wiki链接id写错(web-generic-file-upload-content-type-confusion-html-xss-upload→content-type-confusion-html-xss-upload)。原文未对具体WAF做拦截对照，confidence medium标注合理；IIS10/ASP.NET4.0.30319为演示环境未设versions
---

## 一句话结论

ASP.NET（System.Web）的 `HttpMultipartContentTemplateParser` 对 `Content-Type` 的 `boundary` 参数和 `Content-Disposition` 的 `filename`/`name` 解析比标准写法宽松得多：boundary 前允许逗号、分号、空格乃至 `\u0085`/`\u00a0` 等字符分隔，`Content-Disposition` 不需要 `form-data`，`filename=` 前可以塞任意垃圾、值两侧可用特殊空白包裹；原文用 `Content-Type: multipart/form-data,;;;;;;;,,boundary =   aaa` 与 `Content-Disposition: aaaaaaaaaafilename= 11.aspx ;aaaaaaaaa` 让 .NET 仍把文件按 `11.aspx` 保存到 Web 根目录。当 WAF 按严格标准解析 multipart 时，它可能识别不出这次上传的真实 filename/扩展名，而 .NET 已把 aspx 文件落到 Web 目录，形成上传侧解析差异绕过。

## 原理

- **解析入口**：`Request.Files` 惰性触发 `HttpRequest.EnsureFiles()` → `FillInFilesCollection()` → `GetMultipartContent()` → `HttpMultipartContentTemplateParser.Parse(data, length, boundary, encoding)`。`FillInFilesCollection` 只要求 `Content-Type` 以 `multipart/form-data` 开头（`StringUtil.StartsWithIgnoreCase`），之后全部交给宽松解析器。
- **boundary 提取宽松**：`GetMultipartBoundary()` 调 `GetAttributeFromHeader(ContentType, "boundary")`，后者在头部值中查找 `boundary`（忽略大小写），并检查其前一个字符是 `:`、`,` 或空白（`IsWhiteSpace`），后一个字符是 `=` 或空白，命中即取等号后的值。`IsWhiteSpaceLatin1` 把空格、`\t`、`\r`、`\n`、`\u00a0`、`\u0085`（NEL）都视为空白。因此 `multipart/form-data,;;;;;;;,,boundary =   aaa` 被解析出的 boundary 是 `aaa`；`\u0085` 可插在参数名旁作为特殊空白。
- **Content-Disposition 提取宽松**：`ParsePartHeaders` 逐行读 header，按第一个 `:` 分行名与行值，行名忽略大小写比较 `Content-Disposition`/`Content-Type`；`ExtractValueFromContentDispositionHeader` 依次查找 `" name="`、`";name="`、`"name="`（忽略大小写），所以 `form-data` 字段完全可省略，`name=`/`filename=` 前可以填充任意字符（如 `aaaaaaaaaafilename=`）。命中后若值以引号开头则读到下一个引号，否则读到下一个分号并 `Trim()`；`Trim()` 会去掉包括 `\u0085`/`\u00a0` 在内的空白，故 `filename= 11.aspx ;` 归一化为 `11.aspx`。
- **为什么能绕 WAF**：安全设备与业务框架各写一套 multipart 解析器，如果 WAF 按 RFC 严格解析（要求 `multipart/form-data; boundary=...` 的标准形态、`Content-Disposition: form-data; name="file"; filename="x"` 的标准字段），把带逗号/控制空白的 Content-Type 或带垃圾前缀的 Content-Disposition 判为畸形/无文件，而 .NET 仍然从中提取出 `filename=11.aspx` 并交给业务 `SaveAs`，两套解析结果不一致就产生了绕过空间。
- **与普通上传过滤的区别**：本文的落脚点是「WAF 层解析差异」，不是业务层缺少扩展名校验；若业务层自己有白名单，仍会拦截。原文测试程序 `Request.Files[0].FileName` + `SaveAs(Request.MapPath("~/ ")+filename)` 直接把原始文件名拼到 Web 根，是演示 WAF 绕过效果的脆弱落点。
- **验证边界**：原文在 .NET 侧实测了构造请求被接受并按 `11.aspx` 落盘（响应回显 filename 与保存路径），但没有针对某个具体 WAF 产品做拦截/绕过对照，WAF 侧效果取决于其 multipart 解析实现，因此本卡 confidence 标 medium。
- **大小写与取值细节**：`Request.Files` 的 name 字段是忽略大小写匹配的；若代码用 `Request.Files["file"]` 取文件而攻击者用垃圾前缀构造 name，可能出现取不到 name 的问题（原文提示），因此构造时要保证 `name=` 值与业务取值一致，只对 `filename=` 做混淆。

## 触发条件

- 目标为 .NET Framework/ASP.NET（System.Web）应用，上传逻辑通过 `Request.Files` 获取文件并用原始 `FileName` 保存/落盘。
- 前端或边界部署了 WAF，且该 WAF 的 multipart 解析器比 .NET 严格（会忽略畸形 Content-Type/Content-Disposition），两套解析结果不一致。
- 业务层未做扩展名白名单/内容校验，或允许 aspx/ashx 等可执行文件落到 Web 可访问目录。
- 中间层（反向代理、WAF）不重写/规范化 Content-Type 与 Content-Disposition 头。

## 利用步骤

1. 确认目标为 IIS + ASP.NET，上传接口使用 `Request.Files`；抓正常上传包观察 Content-Type 与 Content-Disposition 形态。
2. 把 Content-Type 改为分隔符混淆形态：`multipart/form-data,;;;;;;;,,boundary =   aaa`（逗号、分号、空格混排；可尝试 `\u0085`/`\u00a0` 等特殊空白）。
3. body 中的分隔行用 `--aaa`，并把 Content-Disposition 改为带垃圾前缀、去掉 `form-data` 的形态：`Content-Disposition: aaaaaaaaaafilename= 11.aspx ;aaaaaaaaa`；如业务需要 name 字段，另外保证 `name=` 存在且值与业务取值一致。
4. 文件内容填入目标可执行代码（ASPX/ASHX），发送请求；观察响应中业务层返回的文件名/保存路径（原文响应回显 `filename:11.aspx` 与 `save file path:...\11.aspx`）。
5. 访问落地文件验证执行；若 WAF 仍拦截，换用其他分隔符/空白组合或把混淆点移到 Content-Type 的 charset 等参数（Chrome 会自动加 `boundary` 的情况也可利用）。
6. 注意部分 WAF 会对 body 做二次解析并规范化头部，需实际测试其解析器；失败说明该 WAF 与 .NET 解析一致或做了严格校验。

## PoC

原文请求（保存文件内容为 `a`，仅验证解析与落盘；实战替换为 ASPX 代码）：

```http
POST / HTTP/1.1
Host: target
Content-Type: multipart/form-data,;;;;;;;,,boundary =   aaa
Content-Length: 112

--aaa
Content-Disposition: aaaaaaaaaafilename= 11.aspx ;aaaaaaaaa
Content-Type: text/plain

a
--aaa--
```

响应（原文）：`filename:11.aspx`、`save file path:C:\...\WebApplication1\11.aspx`、`file content type:text/plain`，说明 .NET 从被混淆的头部中正确取出了文件名并落盘。

等价的其他 Content-Disposition 形态（原文列举）：

```text
Content-Disposition:\u0;;;;!@#$%^&*(;asdas\u0085d;085filename=11.aspx
Content-Disposition:filename=11.aspx
Content-Disposition:aaaaaaaaaaafilename=11.aspx;aaaaaaaaa
```

## 变体与关联

- 同类「同一 HTTP 报文被不同解析器解释」思路：[[web-php-param-name-leading-space-parser-differential]]、[[web-php-query-string-get-parser-differential-upload]]，本卡是 .NET multipart 解析器与 WAF 的差异。
- 与 [[content-type-confusion-html-xss-upload]] 的区别：那张是 Content-Type 混淆导致 HTML 被当页面解析的 XSS，本卡是文件名解析差异绕过扩展名检查。
- 变体：`Content-Type` 的 `boundary` 参数前加逗号/分号、值两侧加 `\u0085`/`\u00a0`；`Content-Disposition` 用引号包裹值、值末尾加分号、前导垃圾字符；也可利用浏览器自动附加的 `boundary` 与手写 Content-Type 的差异。
- 边界：业务层有扩展名白名单/内容检测、WAF 解析器与 .NET 行为一致、IIS 关闭 aspx 执行或上传目录不可执行时，该绕过失效。

## 检测与防御

- 统一解析：WAF 与业务使用同一套严格 multipart 解析器，或对 Content-Type/Content-Disposition 做规范化后再判断，拒绝非法分隔符、控制字符与超长 header。
- 业务层强制扩展名白名单 + MIME/内容魔数校验，文件名服务端重命名，禁止使用客户端原始文件名；上传目录禁止脚本执行（IIS 对上传目录移除 ASPX/ASHX 处理程序）。
- 检测：请求头出现 `multipart/form-data` 后跟逗号/分号而非分号参数、Content-Disposition 缺少 `form-data` 或 `filename=` 前有异常前缀、header 内含 `\u0085`/`\u00a0` 等非标准空白；上传文件名与业务返回文件名不一致的请求；IIS 日志中对畸形 multipart 的 200 响应。
- 加固：上传文件落盘到 Web 根之外或独立静态域名；开启请求体规范化与 WAF 虚拟补丁；定期用解析差异用例回归测试 WAF。
