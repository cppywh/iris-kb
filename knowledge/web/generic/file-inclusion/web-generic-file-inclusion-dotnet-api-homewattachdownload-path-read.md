---
id: web-generic-file-inclusion-dotnet-api-homewattachdownload-path-read
title: ASP.NET MVC API 的 HomewAttachDownload 把 path 参数直接交给 Server.MapPath + FileStream 流式下载：path=/bin/App_global.asax.dll 可拖走编译程序集
type: scenario
domain: web
path: web/generic/file-inclusion
technique: dotnet-mvc-api-mappath-query-path-file-download
aliases:
- HomewAttachDownload 任意文件下载
- Server.MapPath(path) 文件读取
- ASP.NET 下载 App_global.asax.dll
- MapPath 参数未过滤下载
tags:
- web
- dotnet
- aspnet
- mvc
- file-download
- arbitrary-file-read
- server-mappath
- source-disclosure
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V708
  verified_at: '2026-11-13T22:32:31+08:00'
  notes: 已对照原文及截图核对；匿名 path=/bin/App_global.asax.dll 下载返回 application/octet-stream + attachment，内容 MZ，与卡内 PoC 一致；未验证 web.config 等其他路径与 ../ 越根行为（卡内已注明尝试方式）；dedup_review 成立：与 dotnet-file-down-mappath-traversal 属不同产品/入口/参数的同 sink 变体，非同一条利用链
---

## 一句话结论

某 .NET MVC 教学平台的 `GET /api/CourseStudy/HomewAttachDownload` 把用户传入的 `path` 直接 `Server.MapPath(Path)` 后判断 `File.Exists` 并以 `FileStream` 流式下载，未做任何路径/目录/后缀限制；传 `path=/bin/App_global.asax.dll` 即可下载站点编译后的程序集（响应头 `Content-Disposition: attachment`，内容以 `MZ` 开头），进而反编译得到后端源码逻辑。

## 原理

- **参数直通**：动作签名 `public HttpResponseMessage HomeworkAttachDownload([FromUri] string Path, string FileName)`，函数体 `string path = HttpContext.Current.Server.MapPath(Path);` 直接解析请求参数；`Server.MapPath` 把以 `/` 开头的虚拟路径解析到应用根下，因此 `/bin/App_global.asax.dll`、`/web.config`、`/Global.asax` 等站点内任意文件都落在可解析范围内，**不需要 `../` 穿越**。
- **只判存在不判范围**：`if (File.Exists(path))` 之后 `new FileStream(path, FileMode.Open)` + `StreamContent` 原样输出，没有基目录白名单、扩展名限制或 `Path.GetFullPath` 前缀校验；`FileName` 参数只用于 `Content-Disposition` 的下载文件名（`UrlEncode`），不影响读取目标。
- **编译程序集泄露的价值**：ASP.NET 站点 `bin` 下的 DLL（如 `App_global.asax.dll`、业务 `*.dll`）即后端编译产物，dnSpy/ILSpy 反编译后即是 Controller/BLL 源码，可继续挖 SQL 注入、上传、越权等，是从“任意文件读取”升级为完整源码审计的入口。
- **匿名可达**：该动作位于直接继承 `ApiController` 的 API 控制器中，请求未带 Cookie 仍返回 200，无需登录。

## 触发条件

- 目标为 ASP.NET MVC/WebAPI 应用，存在把请求参数直接交给 `Server.MapPath`/`Path.Combine` 再读文件返回的下载动作。
- 下载动作无鉴权或匿名可达。
- 已知或可枚举站点内绝对虚拟路径（常见固定路径：`/bin/*.dll`、`/web.config`、`/Global.asax`、`/App_Data/*`）。

## 利用步骤

1. 枚举/反编译找到下载动作（关键字：`Server.MapPath`、`File.Exists`、`FileStream`、`Content-Disposition attachment`）。
2. 先请求已知存在文件确认回显（如 `/bin/App_global.asax.dll`），观察响应 `Content-Type: application/octet-stream` 与文件头 `MZ`。
3. 批量拖取 `/bin` 下业务 DLL、`/web.config` 等，反编译审计后续漏洞点。
4. 若需读取 Web 根之外文件，可尝试 `path=/../` 变体（`Server.MapPath` 不允许前导 `..` 越过应用根时需换用其它编码/接口）。

## PoC

```bash
# 原文验证：匿名下载编译程序集
curl -i 'http://target/api/CourseStudy/HomewAttachDownload?path=/bin/App_global.asax.dll&FileName=1.txt'
# HTTP/1.1 200 OK
# Content-Type: application/octet-stream
# Content-Disposition: attachment; filename=1.txt
# 响应体以 "MZ" 开头（PE 程序集），可直接用 dnSpy 打开反编译

# 同接口读取站点内其他文件
curl -o web.config 'http://target/api/CourseStudy/HomewAttachDownload?path=/web.config&FileName=1.txt'
```

## 变体与关联

- 与库内 `web-generic-file-inclusion-dotnet-file-down-mappath-traversal`、`web-generic-file-inclusion-dotnet-ava-download-aspx-server-mappath` 同属 `Server.MapPath` 下载家族；本篇差异是 **path 参数本身即完整虚拟绝对路径、无需相对穿越**，且直接证明可下载 `/bin/*.dll`。
- 与上传链组合：先下载 DLL 反编译找上传/SQLi sink，再用上传点 GetShell、用 SQLi 拖库，形成“源码泄露→审计→利用”完整链。
- 同平台 `Banner Add`、问卷接口等 JSON 返回动作可辅助确认路径与参数命名习惯。

## 检测与防御

- 下载动作改为按 ID 查库映射到固定目录内的文件，绝不接受客户端路径；必须接受路径时用 `Path.GetFullPath` + 基目录前缀校验并禁止 `..`。
- `bin`、`web.config`、`App_Data` 等敏感路径不通过下载接口暴露；IIS 层限制对 `*.dll`、`*.config` 的直接请求（本接口为代码流式输出，需应用层控制）。
- 下载动作统一挂鉴权过滤器；监控对下载接口 `path` 参数包含 `/bin/`、`web.config`、`App_global` 的请求。
