---
id: web-generic-auth-login-response-usertype-tamper-missing-server-authz
title: 登录响应篡改解锁管理员功能：SilverLight 客户端按响应 USERTYPE 渲染菜单，WCF 后端管理接口不做角色校验
type: scenario
domain: web
path: web/generic/auth
technique: login-response-usertype-tamper-client-authz
aliases:
- 修改登录响应越权
- USERTYPE 改 1 管理员
- Burp 改响应包提权
- 客户端菜单权限
- SilverLight 响应篡改
- 前后端权限不一致
tags:
- web
- auth
- authorization
- broken-access-control
- response-tampering
- silverlight
- wcf
- dotnet
- privilege-escalation
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:26:26+08:00'
  notes: 已对照原文核对：CheckLogin 响应 JSON 含 USERTYPE/IsLogined，客户端 client_SyncCMMUserCompleted 反序列化 CMMUser 并写入 CMMSession，InitSow 中 CMMUtils.IsAdmin()=IsLogined && ROLE_ADMIN(“1”).Equals(USERTYPE)，原文 Burp 改 USERTYPE 3→1 后管理菜单出现且教师管理/学生管理/数据导入等功能可用，证明服务端缺功能级鉴权；PoC SOAP 包与截图一致。未验证点：未实际复现；未给产品版本故无 affected_versions。high 合理。
---

## 一句话结论

登录接口返回的 JSON 里带 `USERTYPE`（管理员为 `1`），客户端 SilverLight 程序直接把它存进会话对象并用 `IsAdmin()` 决定是否显示管理菜单；在 Burp 里把普通学生登录响应中的 `"USERTYPE":"3"` 改为 `"1"` 再放行，客户端就渲染出管理员菜单，且由于 WCF 后端的管理接口本身不校验角色，所有管理员功能都能实际调用——这是「客户端按响应做权限判断 + 服务端缺少功能级鉴权」的组合越权。

## 原理

- **角色判断在客户端**：`WLService.svc` 的 `CheckLogin` 返回 `CMMUser` 的 JSON（含 `USERID`、`USERTYPE`、`IsLogined` 等）；客户端 `client_SyncCMMUserCompleted` 用 `JavaScriptConvert.DeserializeObject` 还原对象并写入 `CMMSession.Instance` 的 `IsLogined`、`NAME`、`PASSWORD`、`USERID`、`USERTYPE` 等字段。`InitSow()` 里 `CMMUtils.IsAdmin()` 的判断是 `IsLogined && WLConstants.ROLE_ADMIN("1").Equals(USERTYPE)`，决定 `navigation5~8` 等管理菜单与页面的显示/隐藏。
- **响应可被本地篡改**：登录响应经浏览器到 SilverLight 客户端，攻击者用 Burp 拦截响应把 `USERTYPE` 从 `3` 改成 `1` 再 Forward，客户端完全信任响应内容完成登录态初始化，管理菜单立即出现。
- **真正的问题在服务端**：如果后端在每次管理操作时按会话/数据库重新校验角色，改响应只会「看到」菜单而调用会失败；原文实测管理功能全部可用，说明服务端的管理接口缺少功能级授权检查，角色只在前端被用来隐藏入口——这属于 BFLA（功能级访问控制缺失）。
- **为什么危害成立**：普通学生账号即可获得用户管理、班级管理、教师管理、数据导入等全部管理员功能，可进一步读取/修改数据或结合上传 getshell。
- **与「客户端 admin 参数」的区别**：本场景攻击者不向服务端提交管理员标志，而是篡改服务端发给客户端的登录响应，利用的是「前端当权限权威 + 后端不校验」；若服务端有正确的授权，单纯改响应无效。

## 触发条件

- 应用为富客户端（SilverLight/Flash/桌面客户端）或前端 JS 依据登录响应中的角色字段渲染管理员菜单/功能。
- 后端对应管理接口没有独立的角色/权限校验（只校验已登录，甚至完全无鉴权）。
- 攻击者能拦截并修改登录响应（Burp/ZAP 等本地代理）且客户端不校验响应签名。
- 拥有任意低权限账号或可完成一次登录。

## 利用步骤

1. 用普通账号登录，抓取登录接口（本例 `POST /WLService.svc`，`ActionName=CheckLogin`，`Params=["student","123"]`）的响应。
2. 在响应 JSON 中找到角色字段（如 `"USERTYPE":"3"`），改为 `"USERTYPE":"1"`（管理员常量），保持 `"IsLogined":true`。
3. Burp 开启响应拦截（Do intercept → Response to this request），Forward 放行修改后的响应。
4. 客户端进入已登录界面，确认出现管理菜单（用户管理、班级管理、教师管理等）。
5. 逐个调用管理功能（新增/删除/导入/查询）验证服务端确实执行——证明后端缺少角色校验，而非仅前端显示。
6. 结合其它漏洞（SQL 注入/任意上传）扩大危害。

## PoC

```http
POST /WLService.svc HTTP/1.1
Content-Type: text/xml; charset=utf-8

<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><DoService><requestInfo>
<ActionName>CheckLogin</ActionName><BizName>USTCORi.WebLab.BLL.BLLSystemUser</BizName>
<Params>["student","123"]</Params></requestInfo></DoService></s:Body></s:Envelope>
```

```text
# 响应篡改（普通学生 → 管理员）
<DoServiceResult>{"USERID":"student","USERTYPE":"3","IsLogined":true,...}</DoServiceResult>
                                          ^ 改为 1
```

## 变体与关联

- **变体**：角色字段可能是 `userType`/`role`/`isAdmin`/`permissions` 等；也可能在 JWT/自定义 token 中，若无签名同样可改。
- **变体**：客户端校验响应完整性时，可改本地缓存的会话对象（SilverLight Isolated Storage、浏览器 localStorage）达到同样效果。
- **关联**：[[web-generic-auth-admin-flag-client-parameter-cookie-session]]（客户端可控 admin 参数/Cookie/Session，载体不同）、[[web-generic-auth-cookie-login-response-splice-username-cookie]]（登录响应替换拼 Cookie）、[[web-generic-auth-bfla-rest-method-fuzz-admin-path-video-delete]]（服务端功能级鉴权缺失的直接测试）。
- **边界**：若后端在每个管理接口上做了角色校验，改响应只会改变 UI，功能调用仍被拒绝；富客户端启用响应签名/加密时需先破解签名。

## 检测与防御

- **防御**：服务端按会话身份从数据库重新加载角色并对每个管理接口做功能级授权（授权中间件/注解），不信任客户端提交或显示的任何角色字段。
- **加固**：登录响应加签名/加密（但仍不能替代服务端校验）；管理接口按最小权限划分；对客户端隐藏菜单只作为体验优化。
- **检测**：同一账号短时间内从低权限角色切换到管理员菜单；服务端日志出现普通账号调用管理 ActionName；前端资源/API 调用序列与角色不符；响应被代理修改的迹象（Content-Length/校验和不一致）。
