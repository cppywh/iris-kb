---
id: web-generic-auth-js-unauth-backend-admin-reset-ato
title: 未登录直达后台页并从其 JS 路由表枚举未授权接口：后台用户列表泄露管理员账号手机号、重置密码接管
type: scenario
domain: web
path: web/generic/auth
technique: frontend-js-route-unauth-backend-admin-reset
aliases:
- index.js 泄露 /SystemMng/Index
- 后台页未授权访问
- Index.js 路由表枚举后台接口
- 未授权后台用户管理接口
- 未授权重置管理员密码
tags:
- web
- auth
- broken-access-control
- frontend-js
- unauthorized
- password-reset
- account-takeover
- dotnet
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V813
  verified_at: '2026-11-15T11:00:48+08:00'
  notes: 已对照原文与13张图核对：图03 index.js 中 window.location=/SystemMng/Index；图04 未登录打开后台外壳页且 {{ RoleName }}/{{ TrueName }} 未渲染；图05 Index.js 路由表（已把 FTweb 前缀写全）；图06 后台用户列表含用户名/角色/手机号及重置密码按钮；图07-08 MD5 口令爆破成功；图10-11 改登录响应码仅进外壳页无数据；图12-13 普通用户改 code 提权。未验证点：原文关键请求路径全部打码，未授权用户列表接口的精确 URL 无法复现；未在本机复跑 PoC。
---

## 一句话结论

登录页的 `index.js` 里写死了登录成功后的跳转地址 `/SystemMng/Index`；直接访问该地址无需登录即可打开后台页面，页面自身加载的 `Index.js` 又包含一整张后台接口路由表（区域、文章、频道、专家、证书等），逐个拼接请求即可命中未做服务端鉴权的后台管理接口——本文实际拿到「后台用户」列表（含管理员用户名与手机号），页面上还提供「重置密码」按钮，可进一步接管管理员账号。

## 原理

- **前端路由泄露了后台入口**：Vue/element-ui 登录页把 `window.location = "/SystemMng/Index"` 写在 `index.js` 里，等于告诉攻击者后台首页地址；登录逻辑只依赖登录接口返回的 `StatusCode/Data`，服务端并未在页面层做入口拦截。
- **页面级鉴权缺失**：`/SystemMng/Index` 返回的是后台外壳页，未登录直接请求也能拿到 HTML；页面顶栏的 `{{ RoleName }}`、`{{ TrueName }}` 模板占位符原样输出，说明服务端在没有会话/角色数据的情况下仍渲染了后台页面，只是前端没能完成插值。
- **后台页自带完整接口清单**：后台外壳页加载的 `Index.js` 里是一长串 `if (path.indexOf(...))` 路由分支，列出 `MngRegion/CityList`、`MngRegion/DistrictList`、`FTweb/EditArticle`、`FTweb/channel`、`FTweb/AddContact`、`FTweb/AddLink`、`FTweb/addexpert`、`FTweb/addExpertCategory`、`FTweb/addCertificate`、`FTweb/certificateInfo` 等后台接口——即便菜单按角色隐藏，这些字符串对任何能取到 JS 的人都是明文。
- **接口层同样缺授权**：这些接口只判断请求能否路由到控制器，没有校验会话身份与功能权限；直接请求后台用户管理接口即返回用户列表，包含后台账号、姓名、角色、手机号，以及配套的「编辑 / 删除 / 重置密码」操作入口。
- **为什么能形成接管链**：账号清单解决了「用户名未知」的问题，手机号提供社工/撞库素材，未授权的重置密码接口则可能直接把管理员口令改成攻击者可控值；即便重置不可用，已知管理员用户名也把后续口令爆破的成本降到只需要字典。
- **边界**：页面能打开不等于数据可取——本案数据可取是因为接口本身没鉴权；若后台接口统一挂了认证过滤器，未登录访问只会返回 401/登录页，只能算前端路由泄露。

## 触发条件

- 前后端分离或 MVC 后台系统，登录后跳转路径写死在前端 JS 中（如 `/SystemMng/Index`）。
- 后台外壳页可被未登录直接访问，且外壳页加载的 JS 中包含完整后台接口路径。
- 后台管理接口未做服务端认证/功能级授权（或只在前端菜单/路由守卫处做限制）。
- 后台用户管理接口返回账号、手机号等敏感字段，并提供重置密码类操作。

## 利用步骤

1. 浏览登录页，下载其引用的 JS（本文为 `index.js`），搜索 `location`、`href`、`url`、`/Index` 等关键字，记录登录成功后的跳转路径。
2. 不登录直接访问该后台路径（本文 `/SystemMng/Index`），观察是否返回后台外壳页；若页面出现未渲染的 `{{ RoleName }}` 一类占位符，通常说明服务端在无会话状态下也照常渲染。
3. 下载后台外壳页引用的 JS（本文 `Index.js`），提取所有 `indexOf('/...')`、`url:`、`path:` 常量，得到后台接口清单。
4. 用未登录会话逐个请求接口；优先测 `list`、`getList`、`Index` 一类读接口，观察是否返回 JSON/表格数据。
5. 命中后台用户管理接口后，记录返回的用户名、角色、手机号等字段；检查页面或接口是否提供重置密码/编辑操作，确认其是否同样未鉴权。
6. 以拿到的一个管理员用户名作为已知账号，转入口令爆破或重置流程（见关联卡）；全过程控制请求量，仅做必要验证。

## PoC

直接访问后台首页（无 Cookie）：

```http
GET /SystemMng/Index HTTP/1.1
Host: target
```

从 `Index.js` 提取接口后，未登录请求后台用户列表（路径按实际路由表替换）：

```http
GET /SystemMng/.../UserList HTTP/1.1
Host: target
```

响应返回用户表格数据，字段包含 `UserName`、`RoleName`、`Phone` 等，即确认未授权。

原文截图中的登录响应结构与后台路由示例（字段已打码，仅保留结构）：

```json
{"StatusCode":200,"Info":"用户登陆","Data":{"RoleList":[{"ID":3,"Code":"admin"}],"UserName":"...","TrueName":"...","Phone":"...","RoleName":null,"RoleCode":null}}
```

登录页 JS 中的跳转：

```javascript
window.location = "/SystemMng/Index";
```

## 变体与关联

- **接口来源变体**：JS 路由常量、sourcemap、Swagger、错误页堆栈；本文属于「后台外壳页 JS 路由表」这一种。
- **危害放大变体**：未授权 `resetPassword`/`edit` 接口直接改管理员口令；未授权新增用户接口创建管理员；未授权列表接口批量导出 PII。
- **关联**：[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]（FindSomething 批量提取 JS 接口 + 未授权 PII 导出）、[[web-generic-auth-js-route-leak-idor-update-delete]]（JS 泄露隐藏接口后调 list/update/delete）、[[web-generic-auth-js-admin-username-reset-phone-echo]]（JS 泄露管理员账号 + 找回密码回显手机号）、[[web-generic-auth-login-bruteforce-response-payload]]（拿到用户名后的口令爆破）。
- **边界**：后台接口有统一认证、网关鉴权、菜单接口按会话返回、敏感字段脱敏时，链在最后一步断开。

## 检测与防御

- **入口收敛**：后台页面与静态资源不做安全边界，但后台路由不应在未认证时返回带业务接口清单的外壳页；未登录访问后台路径应统一 302 到登录页。
- **服务端授权**：所有后台接口在服务端做认证 + 功能级授权，禁止依赖前端菜单/路由守卫；重置密码等敏感操作要求管理员权限与二次确认。
- **最小暴露**：JS 不硬编码未使用接口；生产环境关闭 sourcemap；对后台静态资源做访问控制或路径随机化只能提高成本，不能替代接口鉴权。
- **检测**：未登录/低权限会话访问后台接口成功；同一 IP 短时间内遍历大量后台路径；后台用户列表接口被非管理员调用；重置密码接口在异常会话下被调用。
