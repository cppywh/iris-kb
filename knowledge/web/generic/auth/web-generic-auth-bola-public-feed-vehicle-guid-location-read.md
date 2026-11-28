---
id: web-generic-auth-bola-public-feed-vehicle-guid-location-read
title: 社区帖子接口收割车辆 GUID 再打车辆定位接口：BOLA 读取他人车辆位置与车主姓名
type: scenario
domain: web
path: web/generic/auth
technique: bola-public-feed-object-id-harvest-vehicle-location
aliases:
- crAPI BOLA 车辆定位
- vehicleId 收割
- 车辆位置越权
- 公开列表泄露对象 ID
- GUID 不可枚举绕过
tags:
- web
- auth
- bola
- idor
- api
- guid
- enumeration
- pii
- crapi
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:36:09+08:00'
  notes: 已对照原文全文与24张截图核对：端点 /community/api/v2/community/posts/recent 返回 author.vehicleId，/identity/api/v2/vehicle/<guid>/location 越权返回经纬度与 fullName，均与图03-05吻合；无版本信息故未设 affected_versions；靶场环境未实测。
---

## 一句话结论

车辆定位接口只按 URL 中的 GUID 查询对象、不校验对象归属（BOLA）；而社区帖子列表接口会在每条帖子的 `author` 对象里返回作者的车辆 GUID，于是看似不可枚举的 GUID 也能从公开/低权限数据中批量收割，普通登录用户即可读取他人车辆经纬度与车主姓名。

## 原理

- **BOLA 根因**：服务端用客户端传入的对象标识直接查询业务对象，鉴权只判断“是否已登录”，不判断“该对象是否属于当前用户”。车辆的详情/定位接口把路径里的 GUID 当作授权凭据，于是换个 GUID 就能读别人的数据。
- **不可枚举标识不等于安全边界**：GUID 本身不可猜，无法直接遍历；但业务系统里往往有另一个“公开可见”的列表接口会把作者/持有者的完整对象序列化返回。社区帖子列表的每条帖子带 `author.nickname`、`author.email`、`author.vehicleId`、`author.profile_pic_url`，其中 `vehicleId` 正是车辆定位接口需要的 GUID。列表接口把“不可枚举标识”变成了“可从页面/API 批量收集的标识”，GUID 的不可猜性被绕过。
- **数据为何敏感**：定位接口返回 `vehicleLocation` 的 `latitude`、`longitude` 以及车主 `fullName`，把车辆与自然人、实时位置绑定；结合邮箱还能进一步做钓鱼或密码重置（见关联卡）。
- **发现方法**：以普通账号浏览社区/动态页面，抓包看列表响应中的嵌套对象；把任何看起来像目标资源标识的字段（GUID/UUID/自增 ID）收藏下来，回到目标详情接口替换自己的标识做对照。

## 触发条件

- 同一应用同时存在“公开或低权限可读的列表/动态/评论接口”和“按对象 ID 查询私密数据的接口”。
- 列表接口返回对象的内部标识（`vehicleId`、`userId`、`openId` 等），且详情接口直接接受该标识。
- 详情接口只做登录校验，没有对象级归属校验（无 ownership check / ACL）。
- 攻击者持有任意低权限账号；部分实现甚至未授权即可读取列表。

## 利用步骤

1. 用普通账号登录并浏览社区/动态页面，在 Burp 或 DevTools 中抓取列表请求（原文为 `GET /community/api/v2/community/posts/recent`）。
2. 检查响应中的嵌套对象，找到目标资源的对象标识（原文为 `author.vehicleId`，GUID 形式），同时收集 `email` 等附属信息。
3. 翻页或循环调用列表接口，批量收集他人的 `vehicleId`，形成目标清单；GUID 不可猜也不影响，因为无需枚举。
4. 把收集到的 GUID 填进车辆详情/定位接口的路径，替换掉自己的 GUID（原文为 `/identity/api/v2/vehicle/<GUID>/location`）。
5. 观察响应：若返回他人的车辆位置与车主姓名（而不仅是 403/404），即确认 BOLA；用两个账号交叉验证后再脚本化拉取。

## PoC

```http
GET /community/api/v2/community/posts/recent HTTP/1.1
Host: target
Authorization: Bearer <token>

# 响应中每条帖子的 author.vehicleId 即该用户的车辆 GUID（同时泄露 author.email）

GET /identity/api/v2/vehicle/<他人 vehicleId>/location HTTP/1.1
Host: target
Authorization: Bearer <token>

# HTTP/1.1 200 OK
{"carId":"<他人 vehicleId>","vehicleLocation":{"id":8,"latitude":"28.6297622","longitude":"77.2058573","fullName":"<车主姓名>"}}
```

说明：路径与字段取自 crAPI 靶场的实测截图，替换目标系统对应的列表与详情接口即可复用。

## 变体与关联

- 与 [[web-generic-auth-idor-openid-leak-enumerable-query-chain]] 同类：不可枚举标识先由另一个接口泄露，再回填越权接口；本卡是“公开 feed 收割 GUID → BOLA”，该卡是“数字 ID 查询接口泄露 openid → 越权”。
- 列表接口过度返回 author 完整对象，属于关联对象 PII 过返，手法参见 [[web-generic-auth-related-object-pii-overreturn]]。
- 同靶场其他场景：[[web-generic-auth-bola-mechanic-report-sequential-id]]、[[web-generic-auth-otp-bruteforce-password-reset-ato]]、[[web-generic-auth-bfla-rest-method-fuzz-admin-path-video-delete]]、[[web-generic-ssrf-merchant-contact-mechanic-url-fetch]]。
- 标识不可枚举时的其他绕过思路：从导出/搜索接口、前端 JS、分享链接、日志或第三方回调中收集标识。

## 检测与防御

- 每个对象访问都做归属校验：查询前用会话用户过滤（如 `WHERE id=? AND owner_id=?`），或访问控制层比对资源 owner 与当前主体。
- 公开/低权限列表使用专用 DTO，只返回展示所需字段，不返回内部对象标识与邮箱等 PII。
- 不把“ID 不可猜”当授权机制；GUID/UUID 只增加遍历成本，不阻止定向或收割式访问。
- 监控同一账号短时间内访问大量不同对象 ID 的行为（不同 carId 的请求比例、200 响应集中度），并记录对象级访问日志。
