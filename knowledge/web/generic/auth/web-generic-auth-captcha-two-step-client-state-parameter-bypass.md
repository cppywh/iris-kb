---
id: web-generic-auth-captcha-two-step-client-state-parameter-bypass
title: 两步式验证码改密绕过：第二步信任客户端 step/passed_captcha 参数，跳过验证直接改密（DVWA Insecure CAPTCHA Low/Medium）
type: scenario
domain: web
path: web/generic/auth
technique: captcha-two-step-client-state-parameter-bypass
aliases:
- DVWA Insecure CAPTCHA
- 验证码第二步绕过
- step=2 绕过验证码
- passed_captcha=true
- 两步改密逻辑漏洞
- 客户端状态信任绕过
tags:
- captcha
- auth-bypass
- business-logic
- multi-step
- client-side
- dvwa
- php
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V784
  verified_at: '2026-11-14T20:57:27+08:00'
  notes: 原文无本地图片（10 张为 CSDN 外链），按正文代码核对：Low 第二步仅判断 Change+step=='2'、Medium 第二步信任 passed_captcha=='true'，与卡内原理/ PoC 一致；原文实测两种绕过均改密成功。High 级 resp 与 hidd3n_valu3/User-Agent reCAPTCHA 的异或逻辑原文明确『由于有墙，未能复现成功』，按规跳过并在卡内变体如实注明、提醒采用前需自行验证。Impossible 作防御说明。原文未显式标注受影响版本，未设 affected_versions。
---

## 一句话结论

改密流程被拆成两步时，如果第一步校验验证码、第二步只根据客户端提交的 `step=2`（Low）或 `passed_captcha=true`（Medium）就认定「验证码已通过」并直接执行密码更新，攻击者抓包把请求改成第二步（或补上该参数）即可完全跳过验证码改密——服务器从未把「验证码通过」这一事实绑定到会话或一次性凭证上。

## 原理

- **两步流程的状态放在客户端**：Low 级第一步在服务端调用 `recaptcha_check_answer`，成功后返回含 `step=2`、`password_new`、`password_conf` 隐藏域的表单；第二步只判断 `isset($_POST['Change']) && $_POST['step']=='2'`，不再校验验证码。Medium 级同理，第二步检查的是客户端提交的 `passed_captcha` 是否为 `true`。
- **为什么可绕过**：`step` 与 `passed_captcha` 都是请求体里的普通字段，攻击者可以任意构造。服务器没有任何服务端状态（session 标记、一次性 token、签名）证明该请求来自「验证码已通过」的第一步，因此无法区分合法第二步与伪造请求。
- **与验证码实现无关**：即使第三方 reCAPTCHA 校验本身正确，只要「校验结果」不被服务端记住并在执行敏感操作时再次确认，验证码就只是形式。
- **危害形态**：可自动化完成改密/注册/重置等受验证码保护的动作，也常与 CSRF 组合——攻击者诱导受害者浏览器提交伪造的第二步请求，在没有验证码交互的情况下完成敏感操作。

## 触发条件

- 敏感操作（改密、注册、重置、投票等）被拆成多步，验证码只在其中一步校验。
- 后续步骤通过客户端可控字段（`step`、`passed_captcha`、隐藏域等）判断前一步是否完成。
- 服务端未用 session/一次性 token 绑定验证结果。
- 攻击者持有可用会话（如已登录用户改密），或能诱导受害者发起请求（CSRF 场景）。
- 仅限授权测试。

## 利用步骤

1. 登录后进入改密页面，输入新密码并提交，抓取第一步请求（含 `Change`、`step=1`、`password_new`、`password_conf` 及验证码字段）。
2. Low：把 `step` 改为 `2`（可去掉验证码相关参数），保持两次密码一致，发送。
3. Medium：同样改 `step=2`，并增加或修改 `passed_captcha=true`。
4. 服务器返回「Password Changed.」，用新密码重新登录验证改密成功。
5. 若目标流程还有其它多步动作，按同样思路寻找「第二步只信任客户端状态」的入口（注册、重置、支付确认等）。

## PoC

```http
POST /vulnerabilities/captcha/ HTTP/1.1
Host: dvwa
Cookie: PHPSESSID=...; security=low
Content-Type: application/x-www-form-urlencoded

step=2&password_new=test123&password_conf=test123&Change=Change
```

```http
POST /vulnerabilities/captcha/ HTTP/1.1
Host: dvwa
Cookie: PHPSESSID=...; security=medium
Content-Type: application/x-www-form-urlencoded

step=2&passed_captcha=true&password_new=test123&password_conf=test123&Change=Change
```

原文实测：Low 改 `step=2`、Medium 伪造 `passed_captcha=true` 均直接返回改密成功，未经过任何验证码校验。

## 变体与关联

- 同为多步流程状态绕过：[[web-generic-auth-digital-lock-client-validate-step-skip]]（前端暴露 validateCode 并直接提交 step3）。
- 验证码自身缺陷：[[web-generic-auth-captcha-parameter-controlled-universal-code]]（字符集/尺寸参数可控、万能码、验证码不销毁）。
- High 变体（原文代码，因网络原因未复现）：服务端逻辑为「`resp === false` 且（`recaptcha_response_field != 'hidd3n_valu3'` 或 `User-Agent != 'reCAPTCHA'`）则失败」，即硬编码 magic 值与请求头检查可被同时伪造绕过；属「验证码结果判断逻辑写死、依赖客户端可伪造值」的另一形态，采用时需自行验证。
- 边界：服务端把验证码结果写入 session 并在第二步复核、或第二步要求旧密码/一次性 token 时（如 Impossible 级）不成立。

## 检测与防御

- **修复**：验证码通过后把结果写入服务端 session（或签发一次性 token），执行敏感操作的请求必须校验该状态并在使用后销毁；敏感操作改为单请求完成，在同一请求内校验验证码；改密要求旧密码/二次认证。
- **检测**：监控缺少验证码字段或 `step`/`passed_captcha` 等状态参数异常变化的请求；同一会话短时间多次改密/注册；验证码服务端日志与实际业务请求不匹配。
- **加固**：Anti-CSRF token、关键操作二次确认、频率限制与行为风控。
