---
id: code-analysis-source-audit-dotnet-mvc-filter-inheritance
title: .NET MVC 审计要点：控制器继承会自动继承基类的 ActionFilter，派生类未标注鉴权属性不等于未授权
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: dotnet-mvc-inherited-actionfilter-auth-audit
aliases:
- .NET MVC 继承 Filter
- 控制器继承鉴权
- TeachingActionFilter
- 派生 Controller 继承基类过滤器
- ASP.NET MVC 审计 鉴权判断
tags:
- code-analysis
- audit
- dotnet
- aspnet
- mvc
- filter
- authorization
- inheritance
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V708
  verified_at: '2026-11-13T22:32:34+08:00'
  notes: 已对照原文及截图核对；ASP.NET Core Demo 的 AuthorizationFilter 继承实证与 TeachingBaseController/[TeachingActionFilter] 教师校验代码均与卡内描述一致；MVC 5 框架 GetCustomAttributes(inherit:true) 细节为通用知识补充，原文未单独验证旧版 MVC
---

## 一句话结论

.NET MVC/ASP.NET Core MVC 中控制器类上的 ActionFilter/AuthorizationFilter 会随类继承被派生控制器自动继承（Attribute 默认 `Inherited=true`，MVC 收集过滤器时沿类型继承链 `GetCustomAttributes(inherit:true)`），所以审计时“派生 Controller 类上没有鉴权属性”并不代表该控制器未授权；必须沿 `: BaseController` 继承链逐层核对基类过滤器，才能判断动作的真实鉴权要求——反之，直接继承 `ApiController`/`Controller` 而无业务基类的控制器往往就是匿名可达的入口。

## 原理

- **C# 特性继承**：自定义过滤器通常写作 `public class XxxFilter : Attribute, IAuthorizationFilter`，`Attribute` 子类默认 `AttributeUsage(Inherited = true)`；基类上标注的 `[XxxFilter]` 在派生类上通过 `GetCustomAttributes(typeof(XxxFilter), inherit: true)` 依然能取到。
- **MVC 过滤器发现**：框架为每个 Action 收集过滤器时会从控制器类型（含基类链）与方法上取 Attribute，因此只在基类声明的 `[TeachingActionFilter]` 会作用于所有派生控制器/动作。
- **审计影响**：按“类上有没有 Authorize/Filter 属性”逐个 Controller 判断鉴权会得出错误结论——基类带强校验时派生类受保护；基类带弱校验（只判 Session 非空、只判角色字符串）时所有派生类一起可被尝试绕过；无业务基类的裸 `ApiController`/`Controller` 才是未授权高发区。
- **原文实证（Demo）**：
  - `AuthorizationFilter : Attribute, IAuthorizationFilter` 在 `OnAuthorization` 中检查 `context.HttpContext.Request.Cookies["account"]`，为空则 `context.Result = new RedirectToActionResult("Home","Error",null)`；
  - `[AuthorizationFilter] public class Demo1Controller : Controller`；
  - `public class DemoController : Demo1Controller`（类上**没有任何属性**）。
  - 实测：请求 `/demo/index1` 不带 Cookie 被重定向到 `/Error/Home`；带 `account=111` Cookie 正常返回 Demo 页——证明派生控制器继承了基类过滤器。
- **原文实证（真实平台）**：`CourseHomeworkController : TeachingBaseController`，`TeachingBaseController : BaseController` 上标注 `[TeachingActionFilter]`；过滤器 `OnActionExecuting` 要求 `Session["UserInfo"]` 非空且 `UserTypeCode == "JS"`（教师），不满足时 Ajax 请求返回 `timeout`、普通请求重定向 `/Home/Index`。因此该控制器下 `UploadAttach` 等动作是教师权限，不能判为未授权；而同平台直接继承 `ApiController` 的上传/下载 API 动作没有这层过滤器，才是匿名入口。

## 触发条件

- 审计 ASP.NET MVC（.NET Framework）或 ASP.NET Core MVC 应用，目标 Controller 通过继承复用基类逻辑。
- 应用把鉴权/权限判断放在自定义 ActionFilter/AuthorizationFilter/AuthorizeAttribute 中，而非 Action 内联代码。
- 已能反编译或读到 Controller 与其基类代码（dnSpy/ILSpy/源码）。

## 利用步骤

1. 列出所有 Controller 及其继承链（`class X : Y : BaseController`），标记每层声明的过滤器属性。
2. 从 Controller 类型出发沿 `BaseType` 向上，汇总所有 `IAuthorizationFilter`/`IActionFilter` 属性（含全局 `FilterConfig` 注册的过滤器）。
3. 阅读每个过滤器的 `OnAuthorization`/`OnActionExecuting`：判断校验点（Cookie/Header/Session/角色字段）、失败行为（重定向/AJAX timeout/直接放行）。
4. 对“只有弱校验”的过滤器构造满足条件的最小凭证（如任意 Cookie/伪角色值）；对“无任何过滤器”的 ApiController 直接匿名请求。
5. 结合路由（Global.asax/AreaRegistration 或 `[Route]` 特性）确认动作 URL，验证鉴权结论。

## PoC

```csharp
// 过滤器与控制器继承演示（原文 Demo 简化）
public class AuthorizationFilter : Attribute, IAuthorizationFilter {
    public void OnAuthorization(AuthorizationFilterContext context) {
        if (string.IsNullOrWhiteSpace(context.HttpContext.Request.Cookies["account"])) {
            context.Result = new RedirectToActionResult("Home", "Error", null);
        }
    }
}

[AuthorizationFilter]
public class Demo1Controller : Controller { public IActionResult Index() => View(); }

public class DemoController : Demo1Controller {          // 本身无任何属性
    public IActionResult Index1() => View();             // 仍受基类过滤器保护
}
```

```bash
# 带任意满足条件的 Cookie 通过；不带则被重定向
curl -i 'http://target/demo/index1' -H 'Cookie: account=111'   # 200
curl -i 'http://target/demo/index1'                            # 302 -> /Error/Home
```

## 变体与关联

- **弱基类过滤器扩散**：基类过滤器只判 `Session != null` 或角色字符串来自可控参数时，所有派生控制器都继承同一弱点，绕过一处即批量通杀；审计时把基类过滤器当作“统一入口”优先分析。
- **全局过滤器**：`FilterConfig.RegisterGlobalFilters` 注册的过滤器对所有控制器生效，判断单点鉴权时也要一并检查，避免误判“未授权”。
- **ApiController 例外**：WebAPI 的 `ApiController` 体系与 MVC Controller 的过滤器类型不同（`System.Web.Http.Filters`），业务基类过滤器常只挂在 MVC Controller 上，导致 API 控制器裸奔（本平台上传/下载 API 即此类）。
- 与关联卡 `web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path`、`web-generic-file-inclusion-dotnet-api-homewattachdownload-path-read` 对照：借鉴权继承链判断哪些上传/下载动作匿名可达。

## 检测与防御

- 鉴权默认拒绝：全局注册授权过滤器（或 `[Authorize]` + fallback policy），新增控制器默认受保护，而不是依赖开发者逐个挂属性。
- 代码评审/SAST 规则：检查所有 Controller 的继承链与过滤器组合，标注匿名可达动作清单。
- 对 API 控制器单独配置授权策略，避免 MVC 与 WebAPI 两套过滤器体系造成遗漏。
- 弱过滤器改造：不只判 Session 非空，校验服务端可信身份与角色；失败统一返回 401/403，避免重定向/固定字符串暴露校验逻辑。
