---
id: web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path
title: ASP.NET MVC API 控制器未挂鉴权 Filter 的任意文件上传：Path.GetExtension 直拼 + GUID 命名 + JSON 回显路径，上传 aspx 被 IIS 当脚本解析
type: scenario
domain: web
path: web/generic/file-upload
technique: dotnet-mvc-apicontroller-unauth-extension-guid-upload
aliases:
- 教学平台任意文件上传
- ApiController 未鉴权上传
- UploadHeadImg aspx 上传
- UploadHomeworkAttach aspx 上传
- Guid.NewGuid 文件名上传
- ASP.NET MVC 上传 GetShell
tags:
- web
- dotnet
- aspnet
- mvc
- file-upload
- webshell
- aspx
- iis
- unauthenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V708
  verified_at: '2026-11-13T22:32:29+08:00'
  notes: 已对照原文及 27 图核对；两个上传接口空 Cookie 均 200 且回显 GUID+aspx 落地路径，访问触发 ASP.NET 分析器错误；原文仅验证 aspx 被解析、未实际执行 webshell；类继承关系为按 WebAPI 动作签名（IHttpActionResult/HttpResponseMessage）与原文 0x11 TemController:ApiController 佐证推断
---

## 一句话结论

某 .NET MVC 教学平台的 `/api/User/UploadHeadImg` 与 `/api/CourseStudy/UploadHomeworkAttach` 两个 API 动作直接继承 `ApiController`、没有任何鉴权 Filter，服务端用 `Path.GetExtension(上传文件名)` 取后缀并直接拼到 GUID 后面存进 Web 根下目录，还在 JSON 响应里回显完整路径；把文件名改成 `x.aspx` 上传后，访问返回路径即被 IIS 交给 ASP.NET 编译解析（原文以非法内容触发“分析器错误”、源文件正是上传的 aspx），可进一步落地 WebShell。

## 原理

- **鉴权缺口**：ASP.NET MVC/WebAPI 的权限通常做在基类 Controller 上挂的 ActionFilter 里；直接继承 `ApiController` 的类不会带有任何业务基类的过滤器，其所有 `[Route]` 动作默认匿名可达。原文平台中业务 Controller 走 `TeachingBaseController`（带 `[TeachingActionFilter]`，要求 Session 里有 `UserInfo` 且 `UserTypeCode == "JS"` 教师身份），而上传 API 走的是裸 `ApiController`，因此无需登录即可上传。
- **后缀不校验**：代码为 `string extension = Path.GetExtension(httpPostedFile.FileName);` 然后 `string text = Guid.NewGuid().ToString() + extension;`，原始文件名只用来取后缀，后缀原样保留，没有白名单/黑名单，`.aspx` 直接通过。
- **落盘位置在 Web 根内**：`Path.Combine(Server.MapPath("/Uploads/UserSubHomeworkAttach/"), text)` 后 `SaveAs`，上传目录位于站点根下，IIS 对 `.aspx` 有 ASP.NET 处理程序映射，访问即触发编译执行。
- **GUID 文件名不构成障碍**：服务端同时在 JSON 响应中回显 `Path`/`PreviewPath`/`FileName` 等字段（如 `/Uploads/UserSubHomeworkAttach/32fc99ec-....aspx`），攻击者不需要猜文件名，上传与访问一步完成；这与“GUID 命名且不回显路径”的半链上传点有本质区别。
- **落地证据**：原文向两个接口上传内容为 `1111111` 的 `favicon.aspx`（Content-Type 伪装 image/png），访问返回路径时 IIS 返回 ASP.NET“分析器错误”，并在“源文件”处显示 `/Uploads/UserSubHomeworkAttach/32fc99ec-...aspx 行 1: 1111111`——证明该文件已被当作 ASPX 编译，换成合法 ASPX 代码即可执行。

## 触发条件

- 目标为 ASP.NET MVC/WebAPI 应用，存在直接继承 `ApiController` 的上传动作且未挂鉴权过滤器（或鉴权仅做在 UI Controller 基类上）。
- 上传目录位于站点根内，IIS 未禁止上传目录执行脚本（默认允许）。
- 上传逻辑按原始文件名取扩展名且无后缀白名单。
- 上传响应回显落盘路径/文件名（GUID 命名也可利用）。

## 利用步骤

1. 在反编译代码（dnSpy/ILSpy 打开 bin 目录 DLL）或黑盒中枚举继承 `ApiController` 的动作，寻找 `Request.Files`、`SaveAs`、`Path.GetExtension` 组合。
2. 构造 multipart 请求，`filename` 设为 `x.aspx`，Content-Type 可伪装成 `image/png` 绕过弱检查。
3. 从 JSON 响应读取 `Path`/`PreviewPath` 得到实际落盘 URL。
4. 请求该 URL：若返回 ASP.NET 分析器错误/编译错误，说明已按 ASPX 解析；换成合法 ASPX 内容重新上传即可获得脚本执行。
5. 用 WebShell 管理端连接，或执行命令进一步利用。

## PoC

```bash
# 1) 未授权上传 aspx（Cookie 可为空）
curl -i -X POST 'http://target/api/CourseStudy/UploadHomeworkAttach' \
  -F 'file=@payload.aspx;filename=payload.aspx;type=image/png'
# 响应示例：
# {"status":"xxxxxx01","msg":"数据加载成功",
#  "info":{"Path":"/Uploads/UserSubHomeworkAttach/32fc99ec-cfba-46ea-b7df-bb553106f017.aspx",
#          "FileName":"payload.aspx","ExtensionName":".aspx"}}

# 2) 访问落地文件，确认被 ASP.NET 解析
curl -i 'http://target/Uploads/UserSubHomeworkAttach/32fc99ec-cfba-46ea-b7df-bb553106f017.aspx'

# 同类接口：/api/User/UploadHeadImg，字段名 file，落地 /Uploads/UserHeadImg/<guid>.aspx
```

`payload.aspx` 内容为合法 ASPX 即可（原文仅用 `1111111` 验证解析行为，未实际执行命令）。

## 变体与关联

- **TemController.Upload（POST /Upload）**：同样未鉴权、同样 `Guid + 后缀` 落盘到 `/Site/<hxShortName>/images/`，但响应只返回 `Code:OK` 不回显路径，GUID 不可猜，属半链；需配合目录列举/路径泄露才可利用。
- **CourseHomeworkController.UploadAttach（Uploads/HomeworkAttach）**：同样后缀直拼+GUID 命名并回显 `FilePath`，但它继承 `TeachingBaseController`，继承了基类的 `[TeachingActionFilter]`（Session 教师校验），因此仅教师可用——审计时不能因为类上没写属性就当成未授权（见关联卡 .NET MVC 继承 Filter 审计）。
- **BannerModel.Add 的 IconFile**：同一平台 Banner 添加逻辑同样 `Guid+后缀` 落盘到 `/Uploads/BannerImg/` 并在 JSON 中回显 `ImgUrl`，可作为同构上传点继续枚举。
- 与库内 `web-generic-file-upload-aspnet-avatar-extension-aspx-webshell` 等 ASP.NET 上传卡的共性：都是“按原始文件名取后缀 + Web 根内落盘 + IIS 解析”；本篇差异在 **API 控制器未鉴权 + JSON 回显 GUID 路径**，无需登录且无需猜文件名。

## 检测与防御

- 上传动作统一挂继承自业务基类的鉴权 Filter，或对 `ApiController` 全局注册授权过滤器，避免“裸 ApiController”遗漏。
- 服务端按内容/扩展名白名单校验（不能只用 `Path.GetExtension` 直拼），保存时重命名为固定扩展名并去掉可执行后缀。
- 上传目录移出 Web 根，或在 IIS 中对上传目录 `<remove>` 脚本处理程序、禁用 ASP.NET 执行权限。
- 日志/流量侧检测：multipart 请求 `filename` 以 `.aspx/.ashx/.asmx/.config` 结尾，且响应 JSON 出现 `Uploads/...aspx` 路径。
