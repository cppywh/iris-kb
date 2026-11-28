---
id: web-generic-auth-bfla-rest-method-fuzz-admin-path-video-delete
title: REST 视频接口方法枚举 + user→admin 路径替换：普通用户删除他人视频（BFLA）
type: scenario
domain: web
path: web/generic/auth
technique: bfla-rest-method-fuzz-admin-path-video-delete
aliases:
- crAPI BFLA 删除视频
- user 换 admin 路径越权
- 失效功能级授权
- HTTP 方法枚举
- REST 可预测路径
- admin 端点未校验角色
tags:
- web
- auth
- bfla
- broken-function-level-authorization
- rest
- http-method
- idor
- crapi
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:36:15+08:00'
  notes: 已对照原文与图19-24核对：user/videos/30 方法枚举（GET/PUT 200、DELETE 404、PATCH/POST 405），DELETE /identity/api/v2/admin/videos/31 返回 User video deleted successfully，与原文一致；无版本信息；未实测。
---

## 一句话结论

普通登录用户先对视频管理接口做 HTTP 方法枚举，确认服务端按方法分派处理；再按 REST 路径命名规律把 `user` 段换成 `admin`，用同一普通用户 token 直接 `DELETE /identity/api/v2/admin/videos/<id>`，服务端返回 200 并删除他人视频——管理员功能端点只靠“路径不明显”隐藏，没有做角色/功能级授权（BFLA）。

## 原理

- **功能级授权缺失（BFLA）**：对象级授权检查“你能不能操作这个对象”，功能级授权检查“你这个角色能不能调用这个功能”。管理端的删除视频接口属于管理员功能，但服务端只校验请求是否带合法登录 token，没有校验角色是否为 admin，普通用户即可调用。
- **REST 路径可预测**：接口按资源分层组织，同一资源常有多个角色维度的兄弟路径，如 `/identity/api/v2/user/videos/{id}` 与 `/identity/api/v2/admin/videos/{id}`。前端不展示 admin 路径，不代表后端不存在；把角色段替换为 `admin`、`manage`、`internal`、`v2`→`v1` 等常见变体即可探测。
- **方法枚举的价值**：不同 HTTP 方法常由不同 handler 处理，鉴权中间件可能只挂在部分方法/路由上。用 Burp Intruder 把方法名作为 payload 逐个重放同一 URL，观察 200/404/405/500 与响应长度差异，可判断哪些方法被真实路由处理、哪些方法缺少保护。
- **数字资源 ID 可枚举**：视频 ID 为自增数字，与用户无关；一旦 admin 删除接口可调用，遍历 ID 即可删除任意用户的视频，构成完整性破坏。
- **实测结果**：原文在普通用户会话下对 `/identity/api/v2/user/videos/30` 枚举方法（GET/PUT 等返回 200，DELETE 返回 404 而非 405，说明 DELETE 被路由处理），随后按题目提示寻找 admin 端点，将 `user` 替换为 `admin` 并改视频 ID，`DELETE /identity/api/v2/admin/videos/31` 返回 `{"message":"User video deleted successfully.","status":200}`。

## 触发条件

- API 采用可预测的 REST 路径结构，管理功能与普通功能仅靠路径段（user/admin、v1/v2）区分。
- 管理端点只在网关/前端做隐藏或只校验登录，未做服务端角色/功能级授权。
- 资源 ID 为数字或可枚举；删除等状态变更操作没有二次确认或归属校验。
- 攻击者持有任意普通账号并可访问视频管理等基础功能。

## 利用步骤

1. 用普通账号操作视频功能（改名、查看等），抓包记录资源接口路径与请求体，例如 `/identity/api/v2/user/videos/<自己的 id>`。
2. 将该请求发送到 Burp Intruder，攻击类型 Sniper，把 HTTP 方法作为 payload（GET、POST、PUT、PATCH、DELETE、OPTIONS、HEAD、CONNECT），比较状态码与响应长度，识别被路由处理的方法。
3. 按 REST 命名规律构造兄弟路径：把 `user` 换成 `admin`、`manage`、`internal`，尝试版本回退（`v2`→`v1`），并保持原 Authorization 头不变。
4. 对 admin 路径分别尝试 GET/PUT/DELETE 等方法，观察是否返回 200 或业务成功消息。
5. 将视频 ID 改为他人视频的 ID（可从列表、社区分享、顺序遍历获得）执行删除，确认响应成功并检查目标视频是否消失；用两个账号交叉验证。
6. 评估影响面时注意控制操作，避免对生产数据造成不可逆破坏；删除类操作应只在授权测试环境验证。

## PoC

```http
# 1) 方法枚举（普通用户 token）
GET /identity/api/v2/user/videos/30 HTTP/1.1
Host: target
Authorization: Bearer <普通用户 token>
# Intruder 替换方法：GET/PUT 返回 200，DELETE 返回 404（方法被路由），PATCH/POST 返回 405

# 2) 路径替换为 admin，删除他人视频
DELETE /identity/api/v2/admin/videos/31 HTTP/1.1
Host: target
Authorization: Bearer <普通用户 token>
Content-Type: application/json
Content-Length: 26

{"videoName":"<任意视频名>"}

# HTTP/1.1 200 OK
{"message":"User video deleted successfully.","status":200}
```

说明：路径、方法与响应取自 crAPI 靶场实测截图；方法枚举的返回码因框架而异，关键是找出被路由处理且缺少角色校验的 admin 端点。

## 变体与关联

- 同一资源不同 HTTP 方法鉴权不一致（未授权 DELETE/PUT）见 [[web-generic-auth-resource-api-method-authorization-inconsistency]]；本卡强调 admin 功能端点的角色校验缺失，两者常同时出现。
- 后台管理接口缺失角色校验的其他案例：[[cookieshop-admin-order-delete-missing-authz]]。
- 路径段替换与兄弟接口/老版本接口探测的通用思路见 [[web-generic-auth-idor-current-path-replacement-sibling-crud]]；本卡把 `current/me→ID` 的水平替换扩展为 `user→admin` 的垂直功能替换。
- 同靶场其他场景：[[web-generic-auth-bola-public-feed-vehicle-guid-location-read]]、[[web-generic-auth-bola-mechanic-report-sequential-id]]、[[web-generic-auth-otp-bruteforce-password-reset-ato]]。

## 检测与防御

- 每个功能端点显式做角色/权限校验（RBAC/ABAC），管理路由默认拒绝非管理员，不依赖前端隐藏或路径不可猜。
- 授权中间件统一覆盖所有 HTTP 方法，按“路由 + 方法 + 角色”配置，避免不同 handler 鉴权不一致。
- 对管理端点单独部署访问策略（mTLS、IP 白名单、单独网关），并记录操作审计日志。
- 对状态变更操作增加归属校验与二次确认；监控普通账号访问 `/admin/` 等管理路径的行为并告警。
