---
id: web-generic-auth-sso-ticket-raw-employee-id-swap
title: 统一认证跳转子应用的 SSO ticket 直接使用学号/工号：篡改 ticket 冒充教师进入 OA
type: scenario
domain: web
path: web/generic/auth
technique: sso-ticket-raw-account-id-swap
aliases:
- SSO ticket 工号替换
- ticket 参数越权登录
- 统一认证 ticket 伪造
- login/sso ticket 篡改
- 学号工号当 ticket
- 子应用 SSO 信任缺陷
tags:
- web
- auth
- sso
- ticket
- privilege-escalation
- oa
- logic-flaw
- impersonation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V704
  verified_at: '2026-11-13T22:08:44+08:00'
  notes: 已对照原文与图20-21核对：学生登录统一认证后点击 OA 链接，Burp 拦截 GET /seeyon/login/sso?from=sso&ticket=2xxx，将 ticket 改为教师工号后进入 OA；与卡中 PoC/步骤一致。卡中『OA 侧 login/sso 匿名白名单无需登录』系结合致远 CTPSecurityFilter 白名单的推断，原文未直接证明；未复跑。
---

## 一句话结论

统一认证（SSO）跳转到子系统 OA 的链接如果直接把学号/工号这类账号标识当作 `ticket` 参数传给子系统，而子系统的 `/login/sso` 接口不做签名校验、不向统一认证回调核验、也不把 ticket 与当前会话绑定，那么攻击者用自己的低权限账号登录统一认证后，在跳转请求里把 `ticket` 改成目标教师的工号，即可让 OA 以该教师身份建立会话，实现垂直越权登录。

## 原理

- **正常 SSO 的不变量**：统一认证在用户通过身份验证后签发一次性、随机、带签名或不可伪造的 ticket，ticket 与服务端记录的 subject（用户身份）绑定；子系统收到 ticket 后必须回调统一认证的校验接口（或用共享密钥验签）确认 ticket 有效且对应用户，然后才建立本地会话。ticket 本身不应携带可直接解读、可替换的身份标识。
- **缺陷实现**：案例中统一认证跳 OA 的请求形如 `GET /seeyon/login/sso?from=sso&ticket=<账号标识>`，ticket 的值就是学号/工号这类原始账号标识；OA 侧该接口在匿名白名单中（无需已登录），收到 ticket 后直接按该值查用户并建立会话，既没有确认这张 ticket 是统一认证为当前会话签发的，也没有签名/一次性校验。
- **为什么可篡改**：ticket 是客户端可见的 URL 参数，完全由请求方控制；由于子系统只把它当“用户标识”使用，把值换成目标教师工号后，OA 查到的就是教师账号并为其创建会话。攻击者的学生账号在统一认证里是合法的，所以能正常拿到跳转链接和自己的 ticket，替换一步即可越权。
- **为什么会成立**：统一认证与子系统之间的信任边界被简化成“URL 里带谁的账号就是谁”，把身份凭证交给了客户端输入；这是典型的“客户端可控标识被服务端直接当作已认证身份”。
- **前提**：攻击者需知道目标教师的工号（工号常为规则化数字，或可从公开名单、通讯录、招聘公示等处获得）；子系统确实以该参数建立会话（而非仅做前端跳转）。

## 触发条件

- 目标采用统一认证 + 子系统 SSO 跳转，跳转 URL 中带 `ticket` 参数。
- `ticket` 的值为明文账号标识（学号/工号）或可逆编码后的账号标识，而非随机不透明票据。
- 子系统 SSO 接口对 ticket 只做“按值查用户并建会话”，不验签、不回调核验、不与当前会话绑定；该接口可匿名访问。
- 攻击者拥有一个低权限统一认证账号，能正常获取跳转链接并拦截/重放请求。
- 攻击者知道一个权限更高用户的工号（规则可猜或可枚举）。

## 利用步骤

1. 用学生/普通账号登录统一认证，找到进入 OA 子系统的链接，点击并让 Burp 拦截跳转请求。
2. 观察请求：`GET /seeyon/login/sso?from=sso&ticket=<...>`，判断 ticket 是否等于或编码自自己的学号/工号（对比自己的账号标识）。
3. 把 `ticket` 改为目标教师的工号（必要时按其编码规则编码），放行请求。
4. 观察响应：若 OA 返回主页且右上角/个人信息显示为教师账号，说明子系统已按篡改后的身份建立会话。
5. 用该会话访问 OA 中教师/管理功能，验证越权范围；若 ticket 一次性但未绑定用户，可尝试重放或为不同目标批量生成。
6. 若响应要求二次校验（回调 SSO 验签、ticket 已被使用、与 IP/会话绑定），则该实现不可直接篡改，转为检查 ticket 生命周期与绑定逻辑。

## PoC

```http
# 学生登录统一认证后，点击 OA 链接被拦截的原始请求
GET /seeyon/login/sso?from=sso&ticket=<student_id> HTTP/1.1
Host: oa.target.example
Cookie: JSESSIONID=<student_session>
```

```http
# 把 ticket 替换为教师工号后放行
GET /seeyon/login/sso?from=sso&ticket=<teacher_employee_id> HTTP/1.1
Host: oa.target.example
Cookie: JSESSIONID=<student_session>
```

```text
预期：子系统按教师工号建立会话，返回 OA 主页；页面显示的用户身份为教师账号。
（案例中目标为致远 OA 的 /seeyon/login/sso，ticket 原值为学生学号，替换为教师工号后进入 OA。）
```

## 变体与关联

- **变体（编码）**：ticket 可能先做 Base64/十六进制/简单替换再传输；解码后若仍是账号标识，同样可替换后按相同规则编码提交。
- **变体（一次性但不绑定）**：ticket 有有效期/一次性标记但未与用户或会话绑定时，可在有效窗口内为不同目标重放或复用。
- **变体（前端可见 ≠ 可伪造）**：若子应用只在前端展示 ticket，真正建会话仍走服务端回调校验，则此链不成立；必须确认服务端确实以该参数为准。
- **关联**：[[web-generic-auth-identity-selection-id-idor-any-user-login]]（登录后“选择身份”的 id 可篡改）、[[web-generic-auth-sso-subapp-register-mobile-identity-any-user-login]]（子应用绕过 SSO 自建认证）、[[web-generic-auth-cas-service-open-redirect-ticket-theft-ato]]（窃取 CAS ticket 的另一条路径）、[[web-java-component-seeyon-ctpsecurityfilter-servlet-auth-gap]]（login/sso 在匿名白名单中的致远过滤器细节）。
- **边界**：ticket 为 SSO 签发的随机一次性票据且子应用回调验签时不可用；不知道目标工号且无法枚举时无法指定受害者；子系统对 ticket 与来源会话/IP 强绑定、或要求二次认证时链断裂。

## 检测与防御

- **检测**：审计统一认证跳转子应用的请求日志，关注 `ticket` 值等于账号标识（纯数字学号/工号）的请求；同一会话在短时间内提交不同用户的 ticket；`login/sso` 等匿名 SSO 接口出现身份频繁切换。
- **修复**：ticket 必须由 SSO 服务端随机生成、一次性使用、带签名或绑定服务端会话，并在子系统侧回调 SSO 校验后才建立会话；禁止把学号/工号等账号标识直接作为 ticket。
- **加固**：子系统 SSO 接口限制 ticket 有效期与使用次数、绑定来源会话；统一认证与子应用之间使用标准协议（CAS/OIDC/SAML）并验证签名；对工号/学号等身份标识做访问审计，避免其成为可猜凭据。
