---
id: tools-burp-token-extractor-header-token-refresh
title: Burp 宏 + Token Extractor 刷新请求头 Token：JSON 接口下发 accessToken 时自动替换头值后爆破登录
type: scenario
domain: tools
path: tools/burp
technique: burp-macro-token-extractor-header-token-refresh
aliases:
- Token Extractor 插件
- accessToken 请求头自动更新
- 反 CSRF 爆破姿势3
- getToken client_credential
- 请求头 token 替换
tags:
- burp
- token-extractor
- macro
- csrf
- header-token
- bruteforce
- json-api
- tooling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:46:16+08:00'
  notes: 已对照原文与31张图核对：POST /app/getToken client_credential返回data token、accessToken请求头、宏只发getToken、Token Extractor绑定请求2与响应1、日志第87/88请求token一致407667d0...均与原文一致；未实际安装插件复跑。与姿势2卡为不同回填位置（请求头vs参数），判新增成立。
---

## 一句话结论

当一次性 token 由 JSON 接口下发、且携带在请求头（如 accessToken）而非请求参数时，Burp 宏只能保证「先发取 token 请求」，无法改写请求头；配合 Token Extractor 插件把取 token 响应中的值按正则替换到待发请求头，即可让 Intruder/Repeater 连续通过 token 校验并推进到业务爆破。

## 原理

- 该接口的防护要求每个业务请求带一个由 POST /app/getToken（client_credential 授权）实时签发的 token，放在 accessToken 请求头：token 无效时返回 errorCode 500「无效的访问令牌」，token 有效但业务参数错误时返回业务层错误（如短信验证码错误），因此保持 token 新鲜就能把攻击推进到业务校验层。
- Burp 的 Session Handling Rule 宏能在每个业务请求前先执行取 token 请求，但其 `Update current request with parameters` 只识别请求参数（body/query）与 Cookie，不处理自定义请求头；token 在头部时宏单独无法完成回填（姿势2失效）。
- Token Extractor 插件可绑定「请求模板」与「响应来源」：从取 token 的响应中按选中位置生成正则，匹配之后同主机响应里的 token 值，并用它替换请求模板中选中的位置（含请求头值），补上宏覆盖不到的位置。

## 触发条件

- token 位于请求头（或 Burp 宏参数回填覆盖不到的其它位置），由独立 API 下发，响应为 JSON 等可正则提取的格式。
- token 一次性/短时效，业务请求需要每次带新值；取 token 请求与业务请求同主机，便于插件匹配。
- 已能获取调用取 token 接口所需的参数（如 appId/secret/客户端凭据），或已登录到可调用该接口的状态。
- 业务请求的字段（手机号、验证码等）可作为爆破变量。

## 利用步骤

1. 分别抓取取 token 请求（POST /app/getToken，请求体含 appId、grantType=client_credential、secret）与业务请求（POST /account/loginByMobile，请求头 accessToken: <32 位十六进制>），确认 token 无效时返回「无效的访问令牌」。
2. 定义宏：Project options → Sessions → Macros → Add，仅录制 POST /app/getToken；本场景不需要 Configure item（不在宏内提取参数），直接保存。
3. 新建 Session handling rule：Add → Run a macro，选择该宏；Scope 选 Include all URLs 或自定义，Tools 勾选 Repeater/Intruder；用 Logger++ 确认每条业务请求前都自动执行了一次 getToken。
4. 安装并打开 Token Extractor：右键两个请求分别 Send to Extractor；开启 Turn Extractor on，Use suite scope 或指定 host。
5. 在 Extractor 的 Request 区选择要插入数据的请求（业务请求 /account/loginByMobile），选中要替换的值（accessToken 头里的旧 token）；在 Response 区选择提取来源（getToken 的响应），选中要提取的值（JSON `data` 字段的 token）；可开 debug 验证匹配。
6. 回到 Repeater 重放业务请求：宏先取新 token，Extractor 用新值替换请求头，响应从「无效的访问令牌」变为业务层错误（如「短信验证码错误」），说明 token 校验已通过。
7. 用 Logger++ 核对取 token 请求与业务请求的 token 值一致后，把业务请求送入 Intruder 对 mobile/validateCode 等字段爆破。

## PoC

```http
# 宏请求：每条业务请求前执行
POST /app/getToken HTTP/1.1
Host: <target>
Content-Type: application/json

{"appId":"001","grantType":"client_credential","secret":"001"}

HTTP/1.1 200
{"success":true,"errorCode":"200","errorMsg":"成功","data":"<32 位十六进制 token>"}

# 待发业务请求：accessToken 由 Token Extractor 用上面的 data 替换
POST /account/loginByMobile HTTP/1.1
Host: <target>
accessToken: <32 位十六进制 token>
Content-Type: application/json

{"userName":"<user>","validateCode":"123456","mobile":"<mobile>","appId":"001"}
```

- 替换成功后响应不再返回「无效的访问令牌」，而是业务层错误（如「短信验证码错误」），表明请求已通过 token 校验层，可继续对业务参数爆破。
- 实测 Logger++ 中取 token 请求返回的 data 与随后业务请求 accessToken 头值一致（32 位十六进制），每条业务请求前都伴随一条新的取 token 请求。

## 变体与关联

- 若 token 同时出现在请求头和 body，可在 Extractor 中多次选择替换位置；若响应为表单 HTML，可选择页面中的隐藏域值作为提取源。
- 宏自带的参数回填适用于 body/query 中的 token（姿势2）：[[tools-burp-macro-session-rule-refresh-onetime-csrf-token]]。
- 无需预取、响应直接带下一 token 的场景可用更简单的插件方案：[[tools-burp-csrf-token-tracker-auto-update-bruteforce]]。
- 若 token 之外还有签名/加密参数，可叠加 autoDecoder、SignMe 类卡片共同还原请求。

## 检测与防御

- 检测：同一客户端短时间内高频调用 token 签发接口并立即用于业务请求；token 与业务请求严格成对出现；同一来源大量业务失败（如验证码错误）。
- 防御：token 一次性、短时效并绑定客户端指纹/IP/动作；token 签发接口做频率限制与客户端鉴权加固（secret 不可硬编码在客户端）；业务接口叠加验证码、账号锁定与风控，不把 token 校验作为唯一防线。
