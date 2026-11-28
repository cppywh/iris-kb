---
id: web-generic-auth-otp-bruteforce-password-reset-ato
title: 忘记密码 4 位 OTP 无尝试限制：爆破 check-otp 直接重置任意账号密码
type: scenario
domain: web
path: web/generic/auth
technique: forgot-password-otp-bruteforce-check-otp-reset
aliases:
- crAPI 密码重置 OTP 爆破
- check-otp 爆破
- 忘记密码验证码爆破
- 4 位 OTP 账户接管
- OTP 校验与改密合并
tags:
- web
- auth
- otp
- bruteforce
- password-reset
- account-takeover
- crapi
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:36:13+08:00'
  notes: 已对照原文与截图核对：check-otp 请求体含 email/otp/password，命中返回 OTP verified；正文写 v3 而图12抓包为 v2，卡内已注明；图12为 pogba006 账号而正文用 adam007，属原文自相矛盾，PoC 已用占位符；未实测。
---

## 一句话结论

忘记密码流程把 4 位数字 OTP 与“新密码”放在同一个校验请求里提交，服务端既不限制错误尝试次数、不锁定账号，也不作废已发出的 OTP；攻击者只要能触发给受害者发码，就能在 0000–9999 的取值空间内用 Burp Intruder 爆破，命中后同一请求直接设置新密码并返回成功，完成任意账号接管。

## 原理

- **取值空间过小**：OTP 为 4 位纯数字，只有 10^4 = 10000 种可能；没有速率限制/锁定/人机校验时，穷举在工程上完全可行。
- **校验与改密合并**：校验接口（原文抓包为 `POST /identity/api/auth/v2/check-otp`，正文标注 v3）的请求体同时包含 `email`、`otp`、`password`。服务端校验 OTP 通过后直接按同一请求里的 `password` 修改密码，因此一次命中即完成接管，不需要再找“重置密码”的第二步接口。
- **缺少失败计数**：服务端不按“账号 + OTP”累计失败次数，不因多次错误锁定或使验证码失效，也不要求重新发送；失败与成功响应可区分（成功返回 `{"message":"OTP verified","status":200}`，失败返回错误信息/不同长度），构成干净的布尔 oracle。
- **受害者邮箱来源**：同一系统的社区帖子列表接口会在 `author.email` 中返回用户邮箱，攻击者无需事先知道受害者邮箱即可批量选择目标（见关联卡）。
- **版本细节**：原文正文写 `/identity/api/auth/v3/check-otp`，实际抓包截图为 `/identity/api/auth/v2/check-otp`，说明 v2、v3 路由都可能存在同类实现，测试时应同时探测相邻版本路由。

## 触发条件

- 找回密码流程使用 4–6 位纯数字 OTP，有效期较长（数分钟以上）。
- 校验接口没有失败次数限制、账号锁定、递增延迟、图形验证码或 IP 限速。
- OTP 在校验失败后不作废，且校验通过后允许在同请求中直接设置新密码（或有配套的改密接口同样无鉴权）。
- 攻击者能触发向受害者邮箱/手机发送 OTP，且服务端响应能区分成功与失败。

## 利用步骤

1. 找到目标账号的邮箱（可从公开/低权限接口、社区资料等渠道获取），在登录页点击“忘记密码”。
2. 提交受害者邮箱触发 OTP，抓包确认校验接口路径、请求体字段（`email`、`otp`、`password`）与失败响应特征。
3. 把校验请求发送到 Burp Intruder，攻击类型选 Sniper，将 `otp` 设为 payload 位置。
4. Payload type 选 Numbers：From 0000、To 9999、Step 1、Min/Max integer digits 设为 4（不足补零），或在 `password` 中填好期望的新密码。
5. 开始攻击，观察状态码与响应长度/消息；命中通常返回 200 与 `OTP verified`（失败为错误提示、长度不同）。
6. 用受害者邮箱与新密码登录，确认接管；如命中后还需要单独提交改密请求，用同一会话完成。

## PoC

```http
POST /identity/api/auth/v2/check-otp HTTP/1.1
Host: target
Content-Type: application/json

{"email":"<受害者邮箱>","otp":"3174","password":"<攻击者设置的新密码>"}

# 命中响应
HTTP/1.1 200 OK
{"message":"OTP verified","status":200}
```

Burp Intruder 配置要点：payload 位置只标记 `otp` 的值；Numbers payload 0000–9999、固定 4 位；按响应长度或 `OTP verified` 排序找命中项。说明：请求路径与字段取自 crAPI 靶场实测截图，实际目标按同样流程替换接口路径。

## 变体与关联

- 同靶场：受害者邮箱来自社区列表接口过度返回的 `author.email`，该收割过程见 [[web-generic-auth-bola-public-feed-vehicle-guid-location-read]]。
- 同类验证码爆破：短信登录 4 位码无失败限制见 [[web-generic-auth-sms-login-4digit-code-bruteforce-account-takeover]]；2FA 错误即注销但可宏重登绕过见 [[web-generic-auth-2fa-code-bruteforce-macro-relogin-session-rule]]；忘记密码先枚举账号再按锁定阈值撞库见 [[web-generic-auth-forgot-password-enum-lockout-aware-weakpass-brute]]。
- OTP 的其他弱点：可预测生成（时间/序列）、响应回显、绑定对象可篡改、验证码与手机号/邮箱不绑定，分别参见库内对应卡片。
- 若校验与改密分离，可在命中 OTP 后抓改密接口，检查其是否仅凭邮箱/OTP 即可改密。

## 检测与防御

- OTP 至少 6 位并限制有效期（如 5 分钟），校验失败即作废或递增冷却；按账号 + IP 做失败计数与锁定。
- 校验接口前加人机校验或速率限制；同一邮箱连续多次失败后拒绝继续尝试并告警。
- 验证通过后签发一次性重置令牌，改密接口校验该令牌，不要把新密码直接放在校验请求中。
- 返回统一的模糊错误信息，避免通过消息或长度泄露 OTP 是否正确；记录 OTP 校验失败日志并对异常频率告警。
