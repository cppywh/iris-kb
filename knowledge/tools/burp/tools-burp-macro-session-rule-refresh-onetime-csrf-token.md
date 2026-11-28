---
id: tools-burp-macro-session-rule-refresh-onetime-csrf-token
title: Burp 宏 + Session Handling Rule 刷新一次性 CSRF Token：先 GET 取 token 再自动回填业务请求参数
type: scenario
domain: tools
path: tools/burp
technique: burp-macro-session-rule-onetime-csrf-token-refresh
aliases:
- Burp 宏取 token
- SYNCHRONIZER_TOKEN
- 一次性 CSRF Token 自动更新
- Session Handling Rule Run a macro
- 反 CSRF 爆破姿势2
tags:
- burp
- csrf
- token
- macro
- session-handling
- bruteforce
- intruder
- repeater
- tooling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:46:14+08:00'
  notes: 已对照原文与31张图核对：宏录制GET /login、自定义参数SYNCHRONIZER_TOKEN起止value="与" id="SYNCHRONIZER_、Update only following parameters、Scope Include all URLs、Logger++第70/71请求序列均与原文一致；未实际搭建Burp复跑。dedup对比2FA宏重登卡与recursive-grep卡为不同链（本卡为一次性CSRF token回填），判新增成立。
---

## 一句话结论

当 CSRF token 一次性使用、且必须通过单独请求（如 GET 登录页）换取时，用 Burp 宏录制「取 token 请求」，在宏响应中按起止字符串提取 token，再通过 Session Handling Rule 的 Run a macro 动作在每条待发请求前自动执行宏并只回填 token 参数，即可让 Repeater/Intruder 连续重放和爆破登录等受保护接口。

## 原理

- 一次性 token 的防护逻辑是「一次有效、用过即废」：即使拿到合法 token，第二次提交也会被拒绝，单纯重放或 Intruder 批量请求都会因 token 失效而失败。
- Burp 的 Session Handling Rule 支持在每个请求发出前执行一个宏（一串预定义请求），并可把宏最后一条响应中提取到的参数值更新到当前待发请求。宏先 GET 登录页，服务端在 HTML 隐藏域（如 SYNCHRONIZER_TOKEN）中下发新 token；Burp 用「自定义参数位置」在该响应里按起止字符串或正则截取 token，随后把待发 POST 请求中的同名参数替换为新值。
- 宏在每条攻击请求前实时执行，每次提交前都得到一个未使用的新 token，从而绕过一次性校验；宏里只放取 token 的请求、不放攻击请求本身，避免重复发送（Burp 会照常发出当前正在处理的请求）。

## 触发条件

- CSRF token 一次性使用（同一 token 重放必失败），且由独立请求（页面或 API）下发，响应中位置固定、可提取。
- token 位于请求参数（body/query），而不是请求头——宏的参数回填只处理请求参数与 Cookie。
- 攻击请求除 token 外的字段可预知或可枚举（账号已知，密码/验证码待爆破）。
- 宏请求与攻击请求能共享会话（Cookie jar），且宏在攻击请求之前执行。

## 利用步骤

1. 在 Proxy 中分别抓取「取 token 请求」（GET /login）与「带 token 的业务请求」（POST /auth/signIn），确认业务请求的 SYNCHRONIZER_TOKEN 只能使用一次。
2. Project options → Sessions → Macros → Add，录制宏：只包含 GET /login；在 Macro Editor 点 Configure item → Add，定义自定义参数：Parameter name 填 `SYNCHRONIZER_TOKEN`，start after expression 填 `value="`，end at delimiter 填 `" id="SYNCHRONIZER_`，按高亮确认提取正确。
3. 回到 Sessions → Session handling rules → Add，Rule Actions → Add → Run a macro：选择该宏；勾选 `Update current request with parameters matched from final macro response`；选 `Update only the following parameters` 并填入 `SYNCHRONIZER_TOKEN`（避免覆盖 username/password 等业务字段）。
4. Scope 选 Include all URLs（或按目标自定义）；Tools Scope 勾选 Repeater、Intruder 等需要的工具。
5. 在 Repeater 重放 POST /auth/signIn：宏先发 GET /login 取到新 token，再让带新 token 的登录请求发出，响应从「非法 CSRF token」变为成功（如 302）。
6. 用 Logger++ 确认每条业务请求前都自动插入了一条取 token 请求，且两者 token 值一致；随后可把业务请求送入 Intruder 对密码/验证码等字段爆破。

## PoC

```text
# 宏（只在每条业务请求前执行）
GET /login  ->  200
#   响应含 <input type="hidden" name="SYNCHRONIZER_TOKEN" value="<token>" id="SYNCHRONIZER_TOKEN" />
#   自定义参数位置：start after 'value="'   end at '" id="SYNCHRONIZER_'

# 待发业务请求（Session Handling Rule 自动回填 SYNCHRONIZER_TOKEN）
POST /auth/signIn
Content-Type: application/x-www-form-urlencoded

SYNCHRONIZER_TOKEN=<macro-derived-token>&SYNCHRONIZER_URI=%2Flogin&username=<user>&password=<pass>  ->  302
```

- Logger++ 中的实测序列：先 GET /login 返回 200，紧接着 POST /auth/signIn 携带宏提取的新 token 发出并返回 302。

## 变体与关联

- 若 token 由 JSON 接口下发而非页面隐藏域，可在 Define custom parameter 中用 regex group 提取。
- 若 token 位于请求头或需替换请求包其它位置，宏自带的参数回填不适用，改用宏 + Token Extractor：[[tools-burp-token-extractor-header-token-refresh]]。
- 若响应内直接带回下一个 token、无需独立预取，可先用更简单的 CSRF Token Tracker：[[tools-burp-csrf-token-tracker-auto-update-bruteforce]]。
- 宏在爆破前重建会话/重登的用法见 2FA 验证码爆破卡：[[web-generic-auth-2fa-code-bruteforce-macro-relogin-session-rule]]。

## 检测与防御

- 检测：短时间内同一会话出现「取 token 请求 → 业务请求」的高频固定序列；同一账号大量失败尝试；token 与动作/账号不匹配。
- 防御：token 绑定账号、会话与具体动作；校验失败后连同会话一起失效并强制重新认证；敏感接口叠加验证码、MFA 与按账号/IP 的尝试次数限制；不要把一次性 token 当作唯一的自动化防护。
