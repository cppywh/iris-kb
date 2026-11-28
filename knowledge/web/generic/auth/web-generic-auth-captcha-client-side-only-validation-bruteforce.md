---
id: web-generic-auth-captcha-client-side-only-validation-bruteforce
title: 图形验证码只在前端 JS 生成与校验：后端不比对，删除验证码参数或禁用 JavaScript 后直接登录爆破
type: scenario
domain: web
path: web/generic/auth
technique: captcha-client-side-only-validation-bruteforce
aliases:
- 前端验证码绕过
- 客户端校验验证码
- 验证码仅前端验证
- 删除 vcode 参数爆破
- 禁用 JS 绕过验证码
- Pikachu 验证码绕过 on client
tags:
- web
- auth
- captcha
- brute-force
- client-side
- business-logic
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V788
  verified_at: '2026-11-14T22:32:23+08:00'
  notes: 已对照原文核对：on client 关卡『验证码的生成和校验都通过前端实现』、弹框 JS 校验、删除验证码参数/禁用 JS 后爆破、正确填写一次后抓包直爆，均与卡内一致；原文同时出现『请求包中并没有验证码参数』的观察，卡内已用『删除 vcode 或脚本/代理直连』两种形态覆盖，不冲突。dedup_review 成立：既有 captcha-client-refresh-session-reuse 卡为服务端 session 校验但不销毁（识别一次复用），md5-key-signature-forge 卡为服务端校验客户端可复算签名，本卡为后端完全不读取/比对验证码字段，三者触发条件与 PoC 不同，append_scenario 保留；另与 two-step-client-state-parameter-bypass 等非同链。未验证点：原文图片为 CSDN 外链未随文下载（img 目录为空），无法核对截图；PoC 未本机复跑；无受影响版本（Pikachu 教学环境），affected_versions 留空；frontmatter 无 sources/source_url。dup-scan 无涉及本卡 pair。
---

## 一句话结论

登录页的图形验证码如果在浏览器端由 JavaScript 生成、也在 JavaScript 里与用户输入比较（不匹配仅 `alert` 提示），而后端登录接口根本不读取/不比对验证码字段，那么验证码只是前端交互：直接删除 `vcode` 参数、禁用 JavaScript 或用脚本/代理重放登录请求，即可像无验证码一样对密码字典逐条爆破。

## 原理

- 验证码的防护价值来自「服务端强制校验」：后端应把答案存于 session，登录时比对并一次性作废。若生成与校验都在前端完成，后端不参与，验证码只约束正常浏览器用户的交互，不约束任何自定义请求。
- 判断特征：页面源码中可见验证码的随机生成逻辑与 `if(input != code){ alert(...); return false; }` 一类比较；抓登录包可见请求体带 `vcode` 字段但删除后服务端仍按用户名/密码校验（错误只返回密码错误或登录失败，而非验证码错误）；F12 删除输入框、禁用 JS 后验证码图片消失仍可提交。
- 绕过方式：
  1. 抓一次请求后删除 `vcode` 参数直接重放/爆破；
  2. 浏览器禁用 JavaScript，验证码不再显示，页面仍可提交（前端校验代码不再执行）；
  3. 使用 Python requests/Burp Intruder 等不执行 JS 的客户端，完全忽略前端逻辑。
- 与「服务端验证码可复用」的区别：后者后端确实校验，只是不销毁；本场景后端不校验，任何验证码值（甚至无该字段）都能通过。

## 触发条件

- 登录/注册接口的验证码生成与比较均由前端 JavaScript 完成，服务端登录逻辑不读取验证码参数。
- 无账号锁定、IP 限速、失败次数阈值或双因素认证。
- 攻击者可改包/脚本直连登录接口。

## 利用步骤

1. 打开登录页，F12 查看源码，确认验证码值由 JS 生成且比较逻辑在 JS 中（输入错误仅弹窗）。
2. 输入任意账号密码与任意验证码提交，抓包；重放并删除 `vcode` 参数，观察是否仍返回「密码错误/登录失败」而非「验证码错误」。
3. 或直接禁用浏览器 JavaScript，刷新后验证码消失，仍可提交表单。
4. 确认后端不校验后，把登录请求送入 Burp Intruder，将 password 设为变量、加载字典，按响应长度/关键字（如 success）筛选；或用 requests 会话脚本循环提交。
5. 命中后验证登录成功，评估是否需要继续横向。

## PoC

```text
# 正常请求（含前端验证码字段）
POST /vul/burteforce/bf_client.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=123456&vcode=abcd&submit=Login

# 绕过：删除 vcode（后端不校验，仍进入密码比对）
POST /vul/burteforce/bf_client.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=<字典口令>&submit=Login
```

```html
<!-- 前端校验特征：验证码生成与比较都在 JS 中 -->
<script>
function check_code() {
  var code = document.getElementById('code').value;
  if (code != generatedCode) { alert('验证码错误'); return false; }
  return true;
}
</script>
```

```text
# 预期：响应出现 login success（原文 Pikachu on client 关卡即此形态）
```

## 变体与关联

- 变体：前端生成的验证码值参与签名/加密（如 MD5(salt+验证码)）时，需逆向前端算法伪造，见 [[web-generic-auth-client-generated-captcha-md5-key-signature-forge]]。
- 变体：后端校验但验证码不销毁/只在请求生成接口时刷新，见 [[web-generic-auth-captcha-client-refresh-session-reuse]]；两步式改密只信客户端 step/passed_captcha，见 [[web-generic-auth-captcha-two-step-client-state-parameter-bypass]]。
- 关联：[[web-generic-auth-csrf-token-login-bruteforce-recursive-grep]]（token 防爆破的逐请求取 token 爆破）、[[web-generic-auth-login-bruteforce-response-payload]]（爆破响应判读）。
- 边界：后端真正校验验证码、验证码一次性且绑定会话时本方法失效，需转 OCR/打码或其它绕过。

## 检测与防御

- 修复：验证码必须在服务端生成、服务端比对，答案存 session 且每次校验后销毁；前端只展示图片与收集输入。
- 加固：登录失败次数限制/账号锁定/IP 与设备指纹风控；关键接口叠加二次认证；监控高频登录失败与缺少验证码字段的请求。
- 检测：登录请求缺少验证码参数、验证码字段值固定/异常、禁用 JS 后的异常提交；同一 IP 高频尝试与短时间多账号枚举。
