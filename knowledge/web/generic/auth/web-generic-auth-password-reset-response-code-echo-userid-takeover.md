---
id: web-generic-auth-password-reset-response-code-echo-userid-takeover
title: 找回密码任意用户重置：篡改查询响应码推进流程、发码接口回显验证码、userIds 未绑定身份
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-response-code-echo-userid-tamper
aliases:
- 找回密码 0 改 1
- 验证码响应体回显
- updatePassword userIds 篡改
- 任意用户密码重置链
- 密码找回客户端流程信任
tags:
- web
- auth
- password-reset
- response-tampering
- sms-code-leak
- parameter-tampering
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:23:50+08:00'
  notes: 已对照原文与全部17张图片核对：图03/04 姓名=1、手机号=1 查询返回 0 与图05 提示、图07 发码响应 205156、图08 updatePassword&t=... 请求体 userIds=0&password=admin123、图09 密码修改成功、图10 管理员登录失败、图13/14 未授权 mobile_getAllUserInfo/getImportantPeople 返回 user_id/user_tel/user_role、图15 uid=1 为普通安全员、图16 系统管理员另一 user_id、图17 置后登录成功，均与卡一致。--force dedup_review 复核成立：既有卡分别篡改验证码校验响应复用 sid、篡改 username 隐藏字段、篡改 step/cookie；本卡篡改的是账号查询响应 0→1 推进流程，且叠加发码接口回显验证码与 userIds 未绑定三步，PoC 与触发条件均不同，不属于同一链。原文无组件受影响版本，affected_versions 留空正确；未实际复现。
---

## 一句话结论

找回密码流程把「账号是否存在」交给前端根据接口返回值 `0/1` 判断、发码接口又把短信验证码直接回显在响应体、最后 `updatePassword` 只接收客户端提交的 `userIds` 与新密码且不校验服务端验证状态时，攻击者把查询响应的 `0` 改成 `1` 推进到发码步骤、读出验证码、再把 `userIds` 改成任意用户 ID，即可重置任意账户密码；原文用普通用户验证后成功登录，管理员的 uid 则通过未授权用户列表接口定位。

## 原理

- **步骤状态在客户端**：找回密码是多步向导（输入姓名/手机号 → 安全验证 → 设置新密码）。第一步查询接口对不存在的账号返回 `0`，前端据此提示“暂未查询到账号信息”；服务端没有把“账号已确认/验证码已通过”写入会话或签发 reset token，步骤推进完全依赖前端看到的响应值。
- **响应篡改绕过前端门槛**：Burp 拦截第一步响应，把响应体 `0` 改成 `1`，前端认为账号存在并进入第二步，同时自动请求后端发码接口——说明“是否允许进入下一步”由客户端判断，改包即可跳过第一层校验。
- **验证码回显**：发码接口的响应体直接返回了短信验证码（原文为 `205156`），攻击者无需持有受害者手机即可完成“安全验证”，验证码这层防线等同于不存在。
- **重置接口身份未绑定**：第三步 `updatePassword` 的请求体只有 `userIds` 和 `password`：`userIds=0&password=admin123`。正常流程里 `userIds` 应是刚刚通过验证的用户，但服务端未校验它与验证码/会话的绑定关系，直接按客户端提交的 ID 改密；响应 `1` 表示修改成功。
- **管理员定位**：原文默认 uid=1 是管理员，重置后登录失败；随后在 APP 下载二维码对应的 APK 中发现两个移动端接口（`mobile_getAllUserInfo`、`getImportantPeople`），未授权访问即返回全部用户的 `user_id`、`user_tel`、`user_name`、`user_role`、`unit_name` 等字段，据此确认 uid=1 只是普通员工、真正的“系统管理员”是另一个 user_id。
- 根因是三类客户端信任叠加：前端信任响应码决定流程、服务端把验证码交给响应体、重置接口信任客户端用户标识且不复核验证状态。

## 触发条件

- 找回密码为多步前端流程，步骤推进依赖可被篡改的响应值/参数/前端变量，服务端无一次性 reset token 或服务端会话状态。
- 短信/邮箱验证码接口在响应体中返回验证码（或验证码可预测、可爆破、可复用），且未与会话绑定。
- 重置密码接口接受客户端提交的 `userIds`、`username`、`phone` 等用户标识，且不校验该标识与已通过验证的账号一致。
- 可选：存在未授权的用户列表/信息接口，可枚举 uid、手机号与角色，用于定位管理员等高价值目标。

## 利用步骤

1. 进入找回密码，输入姓名与手机号（可用非法值），抓取第一步查询请求，确认响应为 `0` 和前端提示“未查询到账号”。
2. Burp 拦截该响应，把响应体 `0` 改为 `1` 并放行；前端进入第二步并自动请求发码接口。
3. 查看发码接口响应体，直接读取短信验证码（原文 `205156`）。
4. 填入验证码进入第三步，输入新密码，抓取 `updatePassword` 请求：`userIds=0&password=admin123`。
5. 把 `userIds` 改为目标用户 ID 提交，响应 `1` 表示修改成功；用新密码登录目标账户验证。
6. 若不知道目标 uid，可从 APK/前端 JS 中找未授权用户信息接口（原文 `mobile_getAllUserInfo`），批量取 `user_id`/`user_tel`/`user_role`，按角色字段过滤出“系统管理员”，避免盲目猜测 uid=1。

## PoC

```text
# 1) 第一步查询（账号不存在）
POST /<reset-query> HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=1&user_tel=1
# 响应体：0

# 2) Burp 拦截响应，把 0 改为 1 放行后，前端自动请求发码接口
# 响应体：205156

# 3) 设置新密码（userIds 为客户端可控的用户 ID）
POST /<...>/updatePassword?t=0.8387573636655955 HTTP/1.1
Content-Type: application/x-www-form-urlencoded

userIds=0&password=admin123
# 响应体：1

# 4) 将 userIds 改为目标用户 ID 后重复提交，即可重置该用户密码
```

```text
# 未授权用户列表接口（APK 中发现，返回全部用户）
method=mobile_getAllUserInfo
# 返回字段示例：user_id、user_tel、user_name、user_role（系统管理员）、unit_name、layer_name、jobSort
```

## 变体与关联

- 响应码变体：`0/1`、`false/true`、`success/statusCode`；与 [[web-generic-auth-password-reset-response-tampering-sms-bypass]] 的区别是后者篡改的是“验证码校验失败”的响应，本卡篡改的是“账号查询”响应并叠加验证码回显与 `userIds` 重置。
- 用户标识变体：`userIds`、`username`、`phone`、`uid` 等；与 [[web-generic-auth-password-reset-username-tampering]]、[[web-generic-auth-password-reset-step-param-final-skip-username-cookie]] 同属“重置接口信任客户端用户标识”，本卡额外依赖发码回显与响应码篡改两步。
- 验证码回显/泄露的其他形态：前端响应体直接返回、验证码写在 Cookie/URL、图片验证码答案回显（[[web-generic-auth-image-captcha-answer-response-echo]]）；也可结合验证码爆破（[[web-generic-auth-sms-4digit-code-bruteforce-arbitrary-registration]]）。
- 未授权用户列表用于定位目标：见 [[web-generic-auth-endpoint-granularity-unauth-list-bulk-pii]]、[[web-generic-auth-js-api-discovery-unauth-pii-mass-export]]；原文还通过注册时的“用户名或手机号已存在”回显做账号枚举。
- 与 [[web-generic-auth-uid-resetpwd-hardcoded-default-password]] 的区别：后者是默认口令重置，本卡是完整找回密码链的任意用户改密。

## 检测与防御

- 服务端维护找回密码状态机：账号确认、验证码通过后签发一次性、短时效、绑定账号与设备的 reset token；最终重置接口只接受 token 解析出的用户，不接受客户端 `userIds`/`username`。
- 验证码只在服务端校验，禁止出现在响应体、前端变量、日志或 URL；验证码与会话、手机号绑定，限制尝试次数与发送频率。
- 查询账号存在性时返回统一模糊提示，避免“暂未查询到账号信息”暴露账号是否注册；注册/找回接口都需防枚举。
- 未授权用户列表接口补齐鉴权与数据范围校验，不返回手机号、角色等敏感字段。
- 检测：同一账号/设备短时间内多次走找回流程；验证码接口响应中出现 4-6 位数字；查询响应被改为成功但服务端无验证记录却调用重置接口；新密码设置后立即登录成功但缺少重置 token 记录。
