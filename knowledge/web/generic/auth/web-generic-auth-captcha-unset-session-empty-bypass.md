---
id: web-generic-auth-captcha-unset-session-empty-bypass
title: PHP 验证码 session 未初始化：不请求验证码图片、verifycode 留空即弱比较通过并爆破后台
type: scenario
domain: web
path: web/generic/auth
technique: captcha-unset-session-empty-bypass
aliases:
- 验证码绕过
- session 验证码未初始化
- 空验证码登录
- PHP null 弱比较验证码
- 不请求验证码图片
- verifycode 留空
tags:
- php
- captcha
- auth-bypass
- session
- loose-comparison
- bruteforce
- login
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V807
  verified_at: '2026-11-15T07:47:44+08:00'
  notes: 已对照原文及 47 图核对：原文 cms_login.php 中 if ($_SESSION['verifycode'] != $_POST['verifycode']) 无 isset/严格比较，验证码仅由 system/verifycode.php 的 session_start+赋值写入；img03 登录页 img src=/system/verifycode.php，img04 抓包 verifycode= 为空且未请求图片，img05 Intruder 以 123456 命中返回 302、Set-Cookie admin_name=admin/admin_password=e10adc...、Location cms_welcome.php，与卡片机制与响应特征一致。未验证点：未实机复现 PHP 5.4 弱比较（原文环境 PHP 5.4.45，NULL=='' 成立）；卡片未依赖具体版本，不设 affected_versions。dedup 除自身外为 related（一次获取复用、纯前端校验、万能码），非同链。
---

## 一句话结论

当验证码值只由图片生成接口写入 `$_SESSION['verifycode']`，而登录处直接 `if ($_SESSION['verifycode'] != $_POST['verifycode'])` 校验、不做 `isset` 与严格比较时，攻击者只要在同一个会话里从不请求验证码图片，session 中的验证码键就是未设置（NULL），登录请求把 `verifycode` 留空（空串），PHP 弱比较下 `NULL == ""` 成立，`!=` 判定为假即通过校验，可无验证码地对后台口令进行爆破。

## 原理

- **验证码是懒写入 session 的**：常见实现是登录页放 `<img src="verifycode.php">`，图片脚本 `session_start(); ... $_SESSION['verifycode'] = $rand_str;` 才把答案写进会话。若客户端（Burp Intruder、脚本、curl）只发登录 POST、从不请求图片，会话里根本没有 `verifycode` 这个键。
- **弱比较的坑**：`$_SESSION['verifycode']` 未设置时取值为 `NULL`，POST 的空字段是 `""`。PHP 的 `!=` 在两边类型不同时做隐式转换，`NULL == ""` 为真，因此 `NULL != ""` 为假，校验通过并继续执行登录逻辑。
- **为什么浏览器里不一定复现**：正常浏览器会加载验证码图片，把 session 值写入后再提交，此时必须给出正确验证码；而爆破工具/代理直接重放登录请求，不执行页面 JS、不加载图片，正好落在未初始化分支上。这也是「Burp 不解析 JS」类写法的真正原因。
- **危害链**：验证码本用于阻断口令爆破，一旦可空值通过，后台登录即可用字典/弱口令无限尝试；本例随后爆破出 123456 并直接获得后台管理权限。
- **边界**：如果登录处写了 `isset($_SESSION['verifycode'])` 检查、用 `===`/`hash_equals` 比较、把验证码在登录页一次性生成并校验后立即销毁，或对登录做频率限制/锁定，则本手法无效。

## 触发条件

- PHP 应用，验证码答案仅由图片/验证码接口写入 session，登录校验处未检查键是否存在。
- 登录逻辑使用 `!=`/`==` 等弱比较，且空 POST 值与未设置的 session 键可被判等。
- 攻击者可维护自己的会话直接发送登录 POST，而不触发图片请求（代理/脚本/Intruder 均满足）。
- 目标后台存在弱口令或可被字典命中的口令。

## 利用步骤

1. 打开登录页抓一次登录请求，确认验证码字段名（如 `verifycode`）与会话 Cookie；记录登录失败的响应特征。
2. 新建/复用会话，但不要请求验证码图片接口；把登录请求中的验证码字段留空（`verifycode=`），其余账号口令正常填写，先手工验证一次错误口令：若返回正常「密码错误」而非「验证码错误」，说明空验证码已通过。
3. 将请求送入 Intruder/自写脚本，对密码字段加载弱口令/字典，保持验证码为空、会话 Cookie 不变，开始爆破。
4. 命中口令的标志：响应状态/长度变化、`Set-Cookie` 写入管理员凭据或跳转后台（如 302 到 `cms_welcome.php`），凭据 Cookie 可直接复用来访问后台。

## PoC

空验证码登录请求（验证码字段留空，未请求过验证码图片）：

```http
POST /admin/cms_login.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 34
Cookie: PHPSESSID=<fresh-session-without-captcha>

a_name=admin&a_password=<guess>&verifycode=&submit=
```

口令正确时的响应特征：

```http
HTTP/1.1 302 Found
Set-Cookie: admin_name=admin
Set-Cookie: admin_password=<md5>
Location: cms_welcome.php
```

按目标实际字段名替换 `a_name`/`a_password`；若验证码字段必填，也可用 `verifycode[]=` 等数组形式观察弱比较/类型转换是否被绕过。

## 变体与关联

- [[web-generic-auth-captcha-client-refresh-session-reuse]]：那张卡是「获取一次验证码后在同一 session 内复用」；本卡是「从不获取验证码，利用未初始化 session 与空值弱比较通过」，触发方式不同。
- [[web-generic-auth-captcha-client-side-only-validation-bruteforce]]：那张卡是后端完全不比对、纯前端校验；本卡后端确实比对，但比较逻辑存在空值缺陷。
- [[web-generic-auth-captcha-parameter-controlled-universal-code]]：万能码/可控字符集绕过，与本卡的空值缺陷可组合排查。
- 同类隐患还有 `$_SESSION['code']` 在验证通过后未销毁导致一码多用、验证码与账号未绑定等。

## 检测与防御

- **校验前先判存在**：`if (!isset($_SESSION['verifycode']) || !is_string($_POST['verifycode'] ?? null) || !hash_equals($_SESSION['verifycode'], $_POST['verifycode'])) { 失败 }`，验证码使用后立即 `unset`。
- **严格比较**：避免 `==`/`!=`；用 `hash_equals` 防类型转换与时序。
- **验证码生成时机**：在登录页服务端生成并写入 session，而不是等图片请求；图片只负责渲染。
- **防爆破**：登录失败次数限制、账号/IP 锁定、延迟与验证码强制刷新；对验证码字段为空、数组、异常类型的请求直接拒绝并记录。
- **检测**：日志中大量登录请求的验证码字段为空/类型异常、同一会话高频登录失败、成功登录前的多次失败序列；命中后立即检查后台是否出现异常操作。
