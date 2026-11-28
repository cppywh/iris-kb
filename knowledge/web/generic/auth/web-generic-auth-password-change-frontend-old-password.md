---
id: web-generic-auth-password-change-frontend-old-password
title: 改密接口旧密码校验仅在前端 AJAX：直接提交 savepwd/newpassword 绕过旧密码校验修改密码
type: scenario
domain: web
path: web/generic/auth
technique: frontend-only-old-password-check-bypass
aliases:
- 旧密码校验绕过
- 仅前端校验旧密码
- savepwd 直接改密
- pwdmodify 前端验证绕过
- 修改密码缺少旧密码校验
- 认证后改密 CSRF
tags:
- web
- auth
- password-change
- client-side
- validation-bypass
- csrf
- java
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V756
  verified_at: '2026-11-14T13:51:10+08:00'
  notes: 已对照原文与全部29张图核对：图25 旧密码错误提示、图26 pwdmodify AJAX 校验（GET /jsp/user.do，data method=pwdmodify&oldpassword）、图27 saveBtn 依据三个 validateStatus 才 submit、图28 直接 POST method=savepwd&newpassword=123&rnewpassword=123（无 oldpassword、无 CSRF token，返回 200）、图29 数据库 admin 密码变为 123，与卡片一致。dedup 唯一 duplicate 为卡片自身；related 候选（unauth-update-by-id、authenticated IDOR、digital-lock step-skip、响应篡改等）均为不同场景（本卡为会话用户+缺旧密码重认证，非 IDOR/非验证码），非同链；dup-scan 无涉及 pair；3 条 wikilink 目标均存在。未验证点：CSRF 面为卡片基于无 token 请求包的推断，原文未实测跨站触发；未复现。
---

## 一句话结论

改密页面用前端 AJAX（`method=pwdmodify&oldpassword=...`）校验旧密码并只在三个输入框均「验证通过」时才提交表单，但后端 `method=savepwd` 只按会话用户更新密码、不重新校验旧密码；攻击者直接 POST `method=savepwd&newpassword=...&rnewpassword=...` 即可在不知道旧密码的情况下改掉当前账号密码，且接口没有 CSRF token，可被跨站触发的风险同样存在。

## 原理

- **前端校验不是安全边界**：页面在旧密码输入框 `blur` 时发 AJAX `GET /jsp/user.do?method=pwdmodify&oldpassword=<输入值>`，用返回 `result == "true"` 设置 `validateStatus`；`saveBtn` 的 click 处理器只有在旧密码、新密码、确认新密码三者 `validateStatus == "true"` 时才 `$("#userForm").submit()`。这些状态只存在于浏览器内存/DOM 属性中，攻击者完全不经过页面逻辑，直接构造 HTTP 请求即可跳过。
- **后端缺少旧密码校验**：`UserServlet` 的 `savepwd` 分支接收 `newpassword`（及确认字段）后按 `session` 中的当前用户执行更新 SQL，并未要求或核对 `oldpassword`；旧密码只在 `pwdmodify` 这个「辅助校验」接口里使用，而该接口的结论不被 `savepwd` 引用。因此直接提交新密码即可改密成功。
- **为什么能改成功**：找到任何已登录会话（正常登录、Cookie/XSS 窃取会话）后，攻击者不需要知道原密码即可把密码改为自己知道的值，从而在会话失效后继续以受害者身份登录（持久化）；原文实测把数据库中 `admin` 用户的密码从原值改成 `123` 并成功。
- **CSRF 面**：改密请求为普通 `application/x-www-form-urlencoded` POST，没有 CSRF token/Referer 校验（原文抓包只带 `method`、`newpassword`、`rnewpassword` 三个字段），若受害者已登录，第三方页面自动提交表单即可静默改密并锁定受害者账号。
- **与「改密越权 IDOR」的区别**：本场景的目标用户取自会话（不是请求里的 username），问题是缺少「旧密码」这一重认证；若接口还接受可控 username/userid，则升级为可改他人密码的 IDOR（见关联卡）。

## 触发条件

- 改密功能依赖前端 JS 校验旧密码，后端 `savepwd`/update 接口不校验旧密码（仅依赖会话识别用户）。
- 攻击者能获得目标用户的已登录会话（会话劫持、XSS 窃取 Cookie、共享终端等），或能诱导已登录用户访问攻击者页面（CSRF，且接口无 token/Referer 防护）。
- 目标未对改密接口做二次认证（如要求重新输入旧密码、短信/OTP 验证）。
- 原文环境为 Java Servlet + JSP 的 smbms 训练项目，接口路径 `/jsp/user.do`，`method=savepwd`。

## 利用步骤

1. 登录后进入改密页面，观察前端逻辑：旧密码输入触发 `pwdmodify` AJAX，`saveBtn` 依据 `validateStatus` 决定是否提交 `#userForm`。
2. 抓取正常改密请求或直接构造：`POST /jsp/user.do`，`Content-Type: application/x-www-form-urlencoded`，body `method=savepwd&newpassword=<新密码>&rnewpassword=<新密码>`，携带受害会话 Cookie。
3. 无需提供 `oldpassword`，服务端返回用户列表/成功页面；随后用新密码登录验证（原文数据库截图中 `admin` 用户密码变为 `123`）。
4. CSRF 变体：构造自动提交表单到同一接口的页面，诱导已登录受害者访问；因无 CSRF token，密码被改为攻击者指定值。
5. 若接口还接受 `userid`/`username` 等目标参数，测试改为他人用户（转 IDOR 链）。

## PoC

```http
POST /jsp/user.do HTTP/1.1
Host: target:8080
Cookie: JSESSIONID=<受害会话>
Content-Type: application/x-www-form-urlencoded
Content-Length: 47

method=savepwd&newpassword=123&rnewpassword=123
```

原文发送该请求后返回 200（页面转回用户管理页），数据库对应用户（admin）的 `userPassword` 被更新为 `123`，证明旧密码校验已被完全绕过。

CSRF 变体：

```html
<form action="http://target:8080/jsp/user.do" method="post" id="f">
  <input name="method" value="savepwd">
  <input name="newpassword" value="hacked123">
  <input name="rnewpassword" value="hacked123">
</form>
<script>document.getElementById('f').submit()</script>
```

## 变体与关联

- **IDOR 升级**：若 `savepwd` 从请求参数而非会话取目标用户，则任意登录用户可改他人密码，参见 `[[web-generic-auth-authenticated-change-password-idor]]`。
- **多步/前端状态机绕过**：同类「仅前端校验」问题也出现在多步验证等流程，见 `[[web-generic-auth-digital-lock-client-validate-step-skip]]`。
- **会话来源**：常与 XSS/会话劫持组合：先用 `[[web-generic-xss-dom-js-scheme-navigation-sink]]` 一类 XSS 窃取 Cookie，再改密持久化；也可利用无 CSRF 防护直接跨站改密。
- **其他校验缺失变体**：后端只校验新密码与确认密码一致、或只校验长度，均不影响本绕过；若后端把旧密码哈希与新密码一起提交给 DAO 但未校验，同样无效。

## 检测与防御

- 检测：审计改密接口是否在服务端校验旧密码；抓包对比正常流程与直接 `savepwd` 请求，缺少 `oldpassword` 仍成功即存在漏洞；监控改密请求是否带 CSRF token/Referer、是否来自异常会话。
- 防御：服务端在改密时强制校验当前密码（并比对哈希），不能信任前端 AJAX `pwdmodify` 的结果；校验「旧密码 + 新密码 + 确认」全部在服务端完成。
- 防御：改密接口加 CSRF token、校验 Origin/Referer，并对改密等敏感操作要求二次认证/OTP；会话劫持场景下可结合设备指纹与异常登录告警。
- 防御：不在前端暴露可被直接调用的校验结论；`pwdmodify` 即使保留，也只能作为 UX 提示，不能替代 `savepwd` 的服务端校验。
