---
id: web-generic-xss-profile-biography-textarea-breakout-stored
title: 会员资料『自我介绍』回显在 textarea 内未编码：</textarea><script> 闭合文本域，跨账号查看资料触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: profile-biography-textarea-breakout-stored-xss
aliases:
- 自我介绍存储型XSS
- 资料页 textarea 闭合
- 个人简介XSS
- textarea 逃逸XSS
- 跨账号触发XSS
tags:
- xss
- stored
- textarea-breakout
- profile
- business-logic
- aspnet
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V816
  verified_at: '2026-11-15T12:25:09+08:00'
  notes: 已对照原文与本地16张图片核对：资料修改页 biography 字段原样提交（ASP.NET，Request 可见 ASPSSESSIONID 类 cookie 与 submit=%CC%E1%BD%BB）、资料页 textarea name=biography rows=5 cols=60 未编码输出、改 username 到他人账号写入 </textarea><script>alert(1)</script> 后另一账号查看弹 1，均与卡一致。PoC 中的 /profile.aspx 为原文打码路径的占位名（原文 URL 全部打码），非原文明确路径。dedup 推荐 new，无受影响版本。
---

## 一句话结论

某 ASP.NET 站点的会员资料「自我介绍」字段被直接存入数据库，并在资料查看页原样输出到 `<textarea name="biography">...</textarea>` 内；提交 `</textarea><script>alert(1)</script>` 即可闭合文本域写入脚本，其他账号打开该用户资料页时触发存储型 XSS。

## 原理

- 数据流：修改资料接口（`POST`，ASP.NET，会话 Cookie 形如 `ASPSSESSIONID...`）接收 `biography` 等字段并原样入库；资料页模板把内容放在 `<textarea name="biography" rows="5" cols="60">` 与 `</textarea>` 之间输出，未做 `htmlspecialchars`/`Server.HtmlEncode`。
- textarea 的解析规则：文本域内除 `</textarea>` 外的标签都会被当作纯文本，因此唯一需要的逃逸序列是 `</textarea>`；闭合后接 `<script>` 即进入正常 HTML 解析上下文执行。
- 存储型放大：payload 持久化在受害者资料中，任何打开该资料页的用户（包括管理员、审核人员）都会触发；若站点同时存在资料越权（username 参数可控），可把 payload 写到高权限账号的资料上，或诱导管理员查看攻击者资料。
- 该站同页还存在改密越权（username 参数可替换），说明资料更新接口整体缺少字段级权限与输出编码，XSS 与账号接管可组合。

## 触发条件

- 攻击者拥有可登录的普通账号（无需后台权限）。
- 资料更新接口允许提交 `biography`/`intro` 等长文本字段，长度与字符限制宽松。
- 资料查看/编辑页将该字段输出在 `<textarea>` 或其他未编码上下文；受害者访问该页面。
- 站点未启用 CSP 或允许内联脚本。

## 利用步骤

1. 登录普通账号，进入「修改资料」，在「自我介绍」中填入 `</textarea><script>alert(1)</script>`（或 `<img src=1 onerror=...>` 等）。
2. 抓包确认 `biography` 字段原样提交、响应 302 成功；必要时保留其他必填字段（用户名、生日、电话等）。
3. 退出登录，用另一个账号打开该用户资料页（或让受害者/管理员访问），脚本执行弹窗。
4. 将 `alert(1)` 替换为读取 Cookie/发起同源后台请求的脚本；若目标是管理员，可结合越权改密或 CSRF 组合利用。

## PoC

```http
POST /profile.aspx HTTP/1.1
Host: target
Cookie: ASPSSESSIONID...=<session>
Content-Type: application/x-www-form-urlencoded

username=<self>&password1=&password2=&email=<mail>&biography=%3C%2Ftextarea%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E&submit=%CC%E1%BD%BB
```

```text
# 资料页渲染（节选）
<textarea name="biography" rows="5" cols="60"></textarea><script>alert(1)</script></textarea>
```

## 变体与关联

- 变体：若站点只过滤 `<script>`，改用 `<img src=1 onerror=alert(1)>`、`<svg onload=alert(1)>`；textarea 上下文同样可先闭合再注入任意标签。
- 变体：同一资料更新接口的 `username` 可控，可越权修改他人资料写入 XSS（见关联卡），或直接越权改密。
- 关联：[[web-generic-xss-xhcms-adset-ad1-textarea-breakout]] 是后台广告设置处的同类 textarea 闭合存储型 XSS；[[web-generic-auth-authenticated-change-password-idor]] 是同站点/同类资料接口的改密越权。
- 边界：输出改为 HTML 实体编码、使用模板自动转义、CSP 禁止内联脚本后失效。

## 检测与防御

- 检测：`biography`/`intro` 等资料字段出现 `</textarea>`、`<script`、`onerror=`、`onload=`；资料页响应中出现未编码的 HTML 标签。
- 修复：所有输出按上下文编码，textarea 内容使用 `htmlspecialchars`/`Server.HtmlEncode`；富文本使用白名单清洗。
- 加固：资料更新接口按会话锁定用户身份并做字段级权限校验；Cookie 设置 `HttpOnly`；部署 CSP。
