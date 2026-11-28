---
id: web-generic-auth-phone-bind-username-parameter-account-takeover
title: 手机号绑定接口信任 username 参数：把任意账号绑到攻击者手机，再走忘记密码重置接管
type: scenario
domain: web
path: web/generic/auth
technique: phone-bind-username-idor-reset-takeover
aliases:
- 绑定手机号越权
- 改绑手机号接管
- 绑定接口 username 参数篡改
- 忘记密码手机号找回接管
- 任意账号绑定手机
tags:
- web
- auth
- idor
- phone-binding
- sms
- password-reset
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V764
  verified_at: '2026-11-14T15:51:46+08:00'
  notes: 已对照原文全文核对（本篇 0 张本地图片，正文图片均为 CSDN 外链未下载）：绑定请求含 username/tel/vcode、vcode 可从获取接口直接取得、改 username=admin 绑定成功、忘记密码手机找回得到新密码并登录 admin 得 key，链条与原文一致；目标手机号来自忘记密码页源码泄露的描述一致。dedup 边界核对成立：与既有 password-reset-unbound-phone-any-phone 相比，本卡缺陷在『绑定接口信任 username 参数』（需先注册登录、可覆盖已绑定号码），既有卡缺陷在『找回流程允许自填任意号码』（目标需未绑定），触发接口/前置条件/PoC 不同，append_scenario 合理，不合并；sms-login-code-not-bound-phone、username-tampering、email-change 等候选均不同机制。PoC 中 bindphone.php/forgot_password.php 为示意端点名（原文截图未随文下载，无法核对真实路径）。原文未标注版本，affected_versions 未设置合理。未对真实目标发包。
---

## 一句话结论

绑定手机号接口把 `username`（或用户 ID）作为请求参数直接使用、不校验该账号是否属于当前会话，且短信验证码不与手机号/用户绑定，攻击者注册普通账号后把 `username` 改成 admin、`tel` 改成自己的手机号即可把目标账号的手机绑定改成自己的号码，再走「忘记密码-手机找回」把 admin 密码重置为攻击者指定的值，完成账号接管。

## 原理

- 绑定手机号的数据流：客户端提交 `username`、`tel`、`vcode`，服务端按 `username` 查账号并把 `tel` 写入绑定字段。问题在于服务端没有把 `username` 与会话用户做归属校验，也没有要求原绑定手机/密码等二次确认——任何登录用户都能替别人改绑。
- 验证码校验也存在同类缺陷：`vcode` 由独立的「获取验证码」接口下发且每次不同，但服务端校验时只验证码本身（或只与会话绑定），不校验「这个验证码是为哪个手机号、哪个绑定操作签发」。攻击者可以直接从接口取一个新鲜验证码用于任意绑定，甚至不需要自己接收短信。
- 绑定成功后，手机号就成为该账号的找回渠道；「忘记密码」按手机号定位账号并发送验证码，攻击者掌握该手机即获得重置权限。
- 本质是「认证因子绑定越权」：把攻击者可控的因子（手机号）绑定到受害者账号，等价于转移账号恢复控制权。与修改绑定邮箱、绑定微信/第三方登录属同一类业务逻辑缺陷，只是渠道不同。
- 原案例中目标手机号还可从忘记密码页源码注释等泄露面获得，说明攻击者往往不需要盲猜号码。

## 触发条件

- 绑定/改绑手机号接口接受用户标识参数（`username`、`uid`、`id` 等）且不校验其与当前会话用户的归属关系。
- 短信验证码未与手机号、用户或具体绑定操作绑定，或获取验证码时不校验原绑定手机/密码。
- 目标账号未绑定手机号，或绑定可被直接覆盖而不需要旧号码验证。
- 忘记密码流程信任账号已绑定手机号，且没有其他强身份要素（证件号、旧密码、人工审核）拦截。

## 利用步骤

1. 收集目标账号标识（admin）和可接收短信的号码；原案例中目标手机号从忘记密码页源码里直接泄露。
2. 注册一个普通账号并登录，进入「绑定手机号」页面，抓取绑定请求，确认参数为 `username`、`tel`、`vcode`。
3. 从获取验证码接口取一个新鲜 `vcode`（若每次获取都返回/发送新码且不与号码绑定，可直接使用）。
4. 把 `username` 改为 `admin`、`tel` 改为攻击者手机号，提交绑定请求，确认绑定成功。
5. 打开「忘记密码」，用攻击者手机号走手机找回，接收验证码并重置 admin 的新密码。
6. 用新密码登录 admin，确认接管；授权测试结束后恢复绑定与密码并清理测试账号。

## PoC

```http
POST /bindphone.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<攻击者已登录会话>
Content-Type: application/x-www-form-urlencoded

username=admin&tel=133xxxxxxxx&vcode=<刚获取的验证码>
```

```http
POST /forgot_password.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=admin&tel=133xxxxxxxx&vcode=<短信收到的验证码>&newpassword=<新密码>
```

成功标志：绑定接口返回成功；随后 admin 用新密码可登录。

## 变体与关联

- 变体：改绑邮箱无二次验证后走「忘记密码-邮箱找回」，见 [[web-generic-auth-email-change-no-verification-password-reset-takeover]]；微信等第三方绑定接口按目标 ID 生成绑定链接，见 [[web-generic-auth-wechat-bind-url-idor-account-takeover]]。
- 关联：忘记密码流程本身不校验手机号归属，见 [[web-generic-auth-password-reset-unbound-phone-any-phone]]；本卡的前置不同——先篡改账号的手机绑定，再走正常的重置流程。
- 变体：`vcode` 与会话绑定但可重放、验证码可枚举、绑定接口同时接受 `email`/`tel` 多字段时逐一测试。
- 边界：绑定接口从会话取用户、要求原手机验证码/密码、目标已绑定且不可覆盖、找回密码强制多要素核验时，该链不成立。

## 检测与防御

- 检测：绑定请求中的 `username`/`uid` 与会话用户不一致；同一账号短时间内被多个手机号绑定/改绑；绑定后立即发起忘记密码；同一 IP 注册新号并立刻改绑他人账号。
- 防御：绑定/改绑接口只接受服务端会话中的用户标识，忽略客户端提交的账号参数；改绑前要求原手机验证码或密码二次认证；短信验证码绑定「手机号 + 用户 + 操作」并一次性使用；绑定变更通知账号属主并记录审计。
- 加固：找回密码统一由服务端按账号映射选择绑定渠道，不允许客户端指定号码/邮箱；对敏感绑定操作增加冷却期与人工审核。
