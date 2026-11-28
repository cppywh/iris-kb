---
id: tools-burp-csrf-token-tracker-auto-update-bruteforce
title: Burp CSRF Token Tracker 自动同步参数 Token：首次重放必须携带有效未用 Token，之后可连续爆破
type: scenario
domain: tools
path: tools/burp
technique: burp-csrf-token-tracker-auto-sync-bruteforce
aliases:
- CSRF Token Tracker
- user_token 自动更新
- 反 CSRF 爆破
- Burp token 同步插件
- DVWA CSRF 修改密码重放
tags:
- burp
- csrf
- token
- bruteforce
- intruder
- repeater
- plugin
- tooling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:46:11+08:00'
  notes: 已对照原文与31张图核对；修正PoC方法：DVWA CSRF改密在原文截图为GET请求（非POST），已同步改staging与knowledge；首次有效未用token的坑、Sync Setting登记user_token、302非成功判据与原文一致；未实际安装插件复跑。dedup top候选为Python Session循环/宏重登类卡，非同链；dup-scan未涉及本卡。
---

## 一句话结论

对每次响应都会刷新、且位于请求参数中的 CSRF token（如 DVWA 改密接口的 user_token），在 Burp 安装 BApp「CSRF Token Tracker」并登记参数名后，Repeater/Intruder 的后续请求会自动带上新 token，受 token 保护的动作重新可连续重放和爆破；成立的关键是第一次重放必须携带一个有效且未使用过的 token，否则插件此后会一直沿用失效值。

## 原理

- CSRF token 的设计目的是让每个敏感请求携带服务端签发的一次性/会话值，攻击者在不读取响应的前提下无法伪造或复用，从而阻断批量重放和爆破。
- CSRF Token Tracker 工作在 Burp 工具层：解析经过它的响应，按登记的参数名取出 token 值，写回之后经过 Burp 的同主机请求的同名参数，相当于在工具侧自动完成「读响应 token → 填请求 token」的循环，使服务端每次看到的都是一个刚下发、未被使用过的值。
- 同步状态取决于第一条被插件接管的请求：第一条带无效/已使用 token 时服务端返回错误页或跳转页，插件从响应中拿到并沿用失效值，之后的重放全部失败（实测「第一次无效就永远无效」）；第一条带有效未用 token 时响应正常并带出新 token，之后每次响应都能继续供值（实测「第一次有效就永远有效」）。

## 触发条件

- CSRF token 位于请求参数（query 或表单/JSON body），而不是请求头或独立 API 响应。
- 每次有效请求的响应中包含下一个可用的 token，不需要单独发请求换取（或插件能跟随跳转拿到新值）。
- 攻击者已能正常登录/进入目标功能，只为自动化重放或对某个字段（如密码、手机号）做 Intruder 爆破而需要持续供 token。
- 若 token 一次性且必须通过额外请求换取，或 token 在请求头中，本插件不适用，改用宏或 Extractor 方案。

## 利用步骤

1. 在 Burp 的 BApp Store 搜索并安装 CSRF Token Tracker。
2. 用浏览器正常发起一次敏感请求（例如修改密码），在 Proxy 抓到带有效 user_token 的请求，确认响应返回新 token 或成功跳转。
3. 打开插件 Sync Setting，勾选 `Sync requests based on the following rules`，Encoding 选 UTF-8，添加规则：Name 填参数名 `user_token`，Host 留空（匹配所有主机）或填目标主机。
4. 将该请求发送到 Repeater 重放，确认响应从「非法 token」变为正常跳转/成功，说明插件已开始自动更新。
5. 把请求发送到 Intruder，只把要爆破的字段设为 payload 位置（token 位置不要设），选择 Payload 后开始攻击，token 参数由插件按每条请求的响应自动更新。
6. 若一开始误用已使用过的 token 重放导致失败，重新从浏览器抓一个有效未用 token 再次建立同步，而不是在同一请求上继续重放。

## PoC

```http
# 首次重放必须携带有效未用的 token（浏览器刚生成、尚未提交过的值）
GET /vulnerabilities/csrf/index.php?password_new=1&password_conf=1&Change=Change&user_token=<valid-unused-token> HTTP/1.1
Host: <target>
Cookie: PHPSESSID=<session>; security=high

# 之后的 Intruder 请求：user_token 由插件按响应自动替换
GET /vulnerabilities/csrf/index.php?password_new=§newpass§&password_conf=§newpass§&Change=Change&user_token=<auto-updated> HTTP/1.1
```

- 实测有效未用 token 重放后响应为 302 跳转，后续请求的 token 持续自动更新；首次用已使用 token 重放同样返回 302，但动作不会真正生效，且插件此后一直失效。注意 302 本身不是成功判据，应结合功能行为（密码是否真的被修改）或 token 是否更新来判断。

## 变体与关联

- 变体：插件支持按主机登记多条规则；目标同时存在多个 token 参数时逐条添加。
- 若 token 每次都要先请求页面/接口换取（一次性 token），插件无法自行预取，改用 Burp 宏 + Session Handling Rule 方案：[[tools-burp-macro-session-rule-refresh-onetime-csrf-token]]。
- 若 token 位于请求头或由 JSON API 下发，宏的参数替换不生效，改用宏 + Token Extractor：[[tools-burp-token-extractor-header-token-refresh]]。
- 与加密参数爆破类卡片（autoDecoder、captcha-killer 等）可叠加：token 同步解决 CSRF，加解密插件解决参数加密。

## 检测与防御

- 检测：同一会话内同一 token 被高频提交；取 token 与用 token 的请求呈固定成对序列且间隔极短；同一账号大量敏感动作请求。
- 防御：token 一次性且与动作、账号、会话强绑定，使用后立即失效；校验失败即让会话内 token 全部失效并强制重新认证；敏感动作按账号 + IP 做尝试次数限制与递增延迟；CSRF token 不能作为对抗自动化的唯一防线，应叠加验证码、MFA 与风控。
