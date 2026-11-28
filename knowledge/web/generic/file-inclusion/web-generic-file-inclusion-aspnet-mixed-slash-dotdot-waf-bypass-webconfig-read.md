---
id: web-generic-file-inclusion-aspnet-mixed-slash-dotdot-waf-bypass-webconfig-read
title: ASP.NET 下载接口 WAF 拦截 ../ 后用正反斜杠交替 ..\/\/\ 穿越读取 web.config
type: scenario
domain: web
path: web/generic/file-inclusion
technique: mixed-slash-dotdot-waf-bypass-traversal
aliases:
- 混合正反斜杠穿越
- ../\/\/\ 绕过
- filepath 参数目录穿越
- WAF 目录穿越绕过
- 任意文件下载 bypass
- webshell 下载点读 web.config
tags:
- file-inclusion
- path-traversal
- arbitrary-file-read
- waf-bypass
- filter-bypass
- aspnet
- dotnet
- iis
- webconfig
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V784
  verified_at: '2026-11-14T20:43:37+08:00'
  notes: 已对照原文与图01-10核对：图02 Burp Intruder admin/aaa 返回 302/6371 与其他 200/5956 区分；图06 正常 filepath=..%2F..%2FUploadEvaluationFiles%2F2023-01-14%2F...doc；图09 直接读 web.config 被 403 拦截提示页；图10 filepath=..\/\/\web.config 返回 200 application/download、Content-Length 6078，web.config 可见 appSettings/MASV21Url。按截图将'连接串与 machineKey'改为'通常含'的泛化表述（截图仅实证 appSettings）。原文称现象可能与程序特性有关（作者自述玄学），机制解释为黑名单字形匹配与 Windows 路径规范化不一致，属合理推断未代码验证。原文未显式标注受影响版本，未设 affected_versions。
---

## 一句话结论

目标 ASP.NET/IIS 站点的下载接口把 `filepath` 参数直接拼进服务端文件路径，普通 `../` 穿越访问 `web.config` 会被 WAF 以 403 拦截；把分隔符改成正反斜杠交替的序列（正文写作 `../\/\/\`，请求截图中为 `..\/\/\web.config` 形式）即可绕过拦截，200 返回 `web.config` 全文（截图实证 `appSettings`，含 `MASV21Url` 等内部地址）；`web.config` 通常还含连接串与 `machineKey`，可继续利用。

## 原理

- **接口本身有穿越**：后台「评价管理」列表的下载功能接收 `filename`（下载显示名）与 `filepath`（服务端相对路径）。正常请求已经使用 `filepath=..%2F..%2FUploadEvaluationFiles%2F2023-01-14%2F...doc` 这类 URL 编码的 `../` 回跳出当前目录，说明参数会参与服务端物理路径拼接并直接回写文件内容。
- **WAF 黑名单拦截**：直接请求 `web.config`（或使用 `../` 及 `/`、`//`、`\`、`\\` 等常规穿越写法）时返回 403「拦截提示」页面，说明 WAF 对敏感文件名和/或穿越序列做了模式匹配。
- **绕过原理是「黑名单」与「最终路径解析器」的语义不一致**：Windows/IIS 的文件 API 把 `/` 与 `\` 同等视为目录分隔符，并会折叠连续分隔符；`..` 后跟一串交替的正反斜杠在路径规范化后仍等价于向上跳一层（最终由 Windows 解析成 `..\web.config`）。WAF 若只匹配单一的连续分隔符形态（如 `../`、`..\`、`//`、`\\`），交替混用的 `..\/\/\` 不在规则内而被放行，进入程序后由操作系统还原为穿越。原文也提到现象可能与程序自身对 `filepath` 的拼接处理有关（作者称「玄学」），核心可复用点即「分隔符混用绕过按字形匹配的穿越黑名单」。
- **为什么危害高**：`web.config` 含 `connectionStrings`、`appSettings`、`machineKey`（可伪造 ViewState/身份票据）等；原文响应里可见 `MASV21Url` 等内部地址与系统标识，可继续内网渗透或进一步 RCE。

## 触发条件

- 下载/读取接口的路径参数可控，且直接参与文件路径拼接、未做规范化后的目录白名单校验。
- 目标为 Windows/IIS（正反斜杠都被当作分隔符；Linux 下反斜杠不是分隔符，本手法不适用）。
- 前置 WAF 用黑名单匹配穿越序列，而不是先规范化再校验。
- 攻击者已能进入后台或该接口本身无需认证（原文是先弱口令 admin/aaa 进后台）。

## 利用步骤

1. 进入后台后找到下载功能，用正常文件触发一次，记录 `filename` 与 `filepath` 参数形态（原文正常值为 URL 编码的 `..%2F..%2FUploadEvaluationFiles%2F...`）。
2. 直接尝试 `filepath=../../web.config` 或其编码形式，确认被 WAF 拦截（403 拦截提示页）。
3. 依次尝试 `/`、`//`、`\`、`\\`、空字符与特殊符号等变体，确认仍在黑名单内。
4. 改用正反斜杠交替序列：`filepath=..\/\/\web.config`（正文写作 `../\/\/\`）；按实际目录深度增减 `..` 与分隔符段。
5. 收到 200 `application/download`，内容为 `web.config` XML；提取连接串、`appSettings`、`machineKey` 等信息。
6. 按需替换目标为 `../bin/xxx.dll`、`../App_Data/...` 等其它站点内文件；用泄露的 `machineKey`/连接串继续利用。

## PoC

```http
GET /EvaluationManage/DataList.aspx?menuid=B9E9D2B5-2F58-4E85-805A-7E3&filename=doc&filepath=..\/\/\web.config HTTP/1.1
Host: target
Cookie: ASP.NET_SessionId=...; AdminUserAccount=admin
```

```text
HTTP/1.1 200 OK
Content-Type: application/download
Server: Microsoft-IIS/8.5
X-AspNet-Version: 4.0.30319

<?xml version="1.0"?>
<configuration>
  <appSettings>
    <add key="SkinId" value="flat" />
    ...
    <add key="MASV21Url" value="http://192.168.40.26:8001/" />
```

原文实测 200 返回 web.config 全文；直接 `../` 请求则返回 403 拦截页。

## 变体与关联

- 普通拼接型穿越见 [[web-generic-file-inclusion-dotnet-file-down-mappath-traversal]]；本卡重点不是拼接缺陷本身，而是 WAF 黑名单被分隔符混用绕过。
- 编码类绕过对照：[[web-generic-file-inclusion-double-encoded-alternating-dotdot-traversal]]（双重编码 + `./../` 交替）、[[web-generic-file-inclusion-encoded-dotdot-predecode-blacklist-bypass]]（`%2e%2e%2f` 先校验后解码）。
- 变体：Windows 目标还可尝试 `....\/`、`..%5c`、`..%255c`、`..;/`、超长分隔符串等；若 WAF 会先规范化，需改用编码/大小写/冗余分隔符等不同层面的差异。Linux 目标应改用 `/` 的编码与冗余形态，`\` 无效。
- 边界：原文对绕过原因未做代码级验证（作者自述「玄学」），具体可用的分隔符组合可能取决于 WAF 规则与 IIS 版本，移植时需现场试；该接口依赖已登录后台或接口未鉴权。

## 检测与防御

- **修复**：对 `filepath` 先做规范化（如 `Path.GetFullPath`）再校验结果必须位于允许的下载根目录内；拒绝任何 `..`、绝对路径与盘符；下载文件名与路径分离处理。
- **WAF**：对路径参数先解码与规范化，再做穿越/敏感文件匹配；覆盖正反斜杠混用、多重编码与冗余分隔符；对 `web.config`、`bin/*.dll`、`App_Data/*` 等敏感路径做服务端直接拒绝。
- **加固**：后台强口令与 MFA（原文弱口令 admin/aaa）；`web.config` 中 `machineKey` 使用随机密钥并定期轮换，连接串使用最小权限账户；IIS 请求过滤配置隐藏段拒绝。
- **检测**：同一会话中 403 拦截后紧跟 200 下载 `web.config` 类请求；`filepath` 参数出现正反斜杠交替、编码叠加等异常模式；敏感文件访问审计。
