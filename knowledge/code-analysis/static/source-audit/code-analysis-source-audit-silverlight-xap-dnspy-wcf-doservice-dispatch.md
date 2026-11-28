---
id: code-analysis-source-audit-silverlight-xap-dnspy-wcf-doservice-dispatch
title: SilverLight 应用审计：.xap 即 zip，dnSpy 反编译得到 MainPage/GetSession，顺 WcfServiceClientFactory 找到 .svc 的 DoService 反射分发再审计 BLL
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: silverlight-xap-dnspy-wcf-doservice-audit
aliases:
- SilverLight 源码审计
- xap 解包
- USTCORi.WebLab 审计
- dnSpy 反编译 SilverLight
- WCF DoService 反射
- .svc 接口发现
tags:
- dotnet
- silverlight
- dnspy
- wcf
- code-audit
- decompilation
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:26:32+08:00'
  notes: 已对照原文核对：ClientBin/USTCORi.WebLab.WebUI.xap 改 zip 解压得 AppManifest.xaml 与 DLL、dnSpy 反编译 MainPage/MainPage()/GetSession()、WcfServiceClientFactory 以 typeof(TService).Name.Substring(1)+./+.svc 生成 WLService.svc、DoService 的 Assembly.Load(USTCORi.WebLab.BLL)+CreateInstance(BizName)+GetMethod(ActionName).Invoke(Params) 反射分发，均与截图一致；medium/high 作为审计工作流卡合理。未验证点：方法论卡未实际复现，混淆/加壳需先脱壳。
---

## 一句话结论

SilverLight 站点的客户端逻辑全部在 `ClientBin/*.xap` 里，`.xap` 本质是 zip：改后缀解压得到 `AppManifest.xaml` 与各 DLL，用 dnSpy 反编译即可读源码；从 `MainPage`/`GetSession` 找到 `WcfServiceClientFactory<TService>` 拼出的 `./<T>.svc`，再读该 `.svc` 的 CodeBehind（如 `WLService.cs`）中的 `DoService` 反射分发（`Assembly.Load(BLL)` → `CreateInstance(BizName)` → `GetMethod(ActionName).Invoke(Params)`），就能把所有 BLL 方法当成 HTTP 攻击面逐个审计。

## 原理

- **SilverLight 打包格式**：`.xap` 是 zip 容器，内含 `AppManifest.xaml`（列出程序集与入口）以及 `USTCORi.WebLab.WebUI.dll` 等托管 DLL；扩展名不是障碍，解压即得。
- **客户端即源码**：SilverLight 用 .NET 编写并随客户端分发，dnSpy 可直接反编译出接近原始 C# 的代码（类、方法、字符串常量都在），因此能还原登录流程、接口地址、参数结构和客户端权限判断。
- **接口发现**：`WcfServiceClientFactory<TServiceClient,TService>.CreateServiceClient()` 用 `typeof(TService).Name.Substring(1)` 拼出服务地址 `./<name>.svc`（如 `IWLService` → `WLService.svc`），再按登录抓包即可确认实际 SOAP 端点。
- **通用反射分发**：`.svc` 的 CodeBehind `DoService(RequestInfo)` 校验 `BizName`/`ActionName` 非空后，`Assembly.Load("USTCORi.WebLab.BLL")`、`CreateInstance(BizName)`、`type.GetMethod(ActionName).Invoke(eval, actionParams)`，把 BLL 的公开方法全部暴露为 SOAP Action；客户端传的 `Params` 是 JSON，服务端反序列化后反射调用。
- **审计路径**：沿 `DoService` 的 `BizName/ActionName` 找到 BLL 方法 → DAL（iBatis `Mapper.QueryForList(stmtId, ...)`）→ 映射 XML（`$`/LIKE、动态 SQL）→ 找到注入；同时审计登录返回字段（USERTYPE）与上传 Handler（`.ashx`），形成完整攻击面清单。
- **为什么有效**：SilverLight 的“安全性靠客户端”假设不成立——客户端二进制可被完全还原，服务端又没有按方法做权限与输入校验，导致业务方法被任意调用。

## 触发条件

- 目标使用 SilverLight 且 `ClientBin/` 下存在 `.xap`（页面/网络请求可见 `*.xap`）。
- 能下载 `.xap`（通常无需认证）并使用 dnSpy/ILSpy 等 .NET 反编译器。
- 服务端 `.svc` 的 CodeBehind 使用反射/通用分发暴露业务方法（或 WCF 契约直接暴露）。
- 有 Burp 等工具抓取客户端与 `.svc` 的 SOAP 交互。

## 利用步骤

1. 访问站点，找到 `ClientBin/<App>.xap` 并下载；`copy a.xap a.zip` 后解压，得到 `AppManifest.xaml` 与 DLL。
2. 用 dnSpy 打开 `*WebUI.dll`，定位 `MainPage` 构造函数与 `GetSession()`，看 `WcfServiceClientFactory` 生成的服务名与登录请求格式。
3. 抓包确认 `POST /<Service>.svc` 的 SOAPAction、`BizName`、`ActionName`、`Params` 结构。
4. 在服务端代码目录/反编译的 BLL DLL 中定位 `DoService` 的反射分发，列出可调用的 `BizName`（BLL 类）与 `ActionName`（方法）。
5. 逐个审计 BLL/DAL 方法及 iBatis XML，寻找 SQL 注入（`$`/LIKE）、越权（无角色校验）、文件上传/读写等 sink，并用 Burp 复现。

## PoC

```bash
# 1. 解包 xap
cp USTCORi.WebLab.WebUI.xap x.zip && unzip x.zip -d xap/
# 得到 AppManifest.xaml 与 USTCORi.WebLab.WebUI.dll 等
```

```text
# 2. dnSpy 反编译后看到的客户端调用（示意）
WcfServiceClientFactory<WLServiceClient, IWLService>.CreateServiceClient()
  -> serviceAddress = "./" + "WLService" + ".svc"
  -> SyncCMMUserAsync()  // 登录
```

```http
# 3. 服务端通用分发（抓包）
POST /WLService.svc HTTP/1.1
Content-Type: text/xml; charset=utf-8

<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><DoService><requestInfo>
<ActionName>CheckLogin</ActionName><BizName>USTCORi.WebLab.BLL.BLLSystemUser</BizName>
<Params>["student","123"]</Params></requestInfo></DoService></s:Body></s:Envelope>
```

## 变体与关联

- **变体**：其它富客户端（Flash/Flex 的 SWF、ClickOnce、Electron asar、微信小程序 wxapkg）同样是“客户端包即源码”，解包/反编译后用相同思路找接口与业务 sink。
- **变体**：服务端可能用 WCF 契约直接暴露（无 DoService 反射），此时按 `svcutil`/WSDL 枚举方法。
- **关联**：[[code-analysis-source-audit-dotnet-mvc-ilspy-route-search]]（.NET MVC 用 ILSpy 找 bin DLL 与路由）、[[web-generic-auth-login-response-usertype-tamper-missing-server-authz]]、[[web-generic-sqli-dotnet-ibatis-dollar-like-soap]]、[[web-dotnet-ashx-upload-query-filename-path-arbitrary-write]]（本篇审计发现的三类漏洞）。
- **边界**：DLL 被混淆/加壳时需先脱壳（Obfuscar 等）；SilverLight 已停止支持，仅存于旧系统/高校/企业内网。

## 检测与防御

- **防御**：把 SilverLight 迁移到服务端渲染/现代前端；服务端对所有 BLL/方法做显式契约、输入校验与角色授权，禁止通用反射分发（`Assembly.Load` + `GetMethod().Invoke` 按请求参数调用）。
- **加固**：`.xap` 不包含敏感逻辑（客户端代码永远可被还原）；服务端最小权限、iBatis 参数绑定、上传白名单。
- **检测**：访问 `ClientBin/*.xap` 的批量下载；SOAP `DoService` 的 `BizName/ActionName` 出现枚举/异常方法名；客户端反编译特征流量（如批量请求不同 ActionName）。
