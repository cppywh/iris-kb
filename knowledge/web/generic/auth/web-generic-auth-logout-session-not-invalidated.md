---
id: web-generic-auth-logout-session-not-invalidated
title: 注销不销毁服务端会话：退出登录后原会话 Cookie 仍可访问已认证页面
type: scenario
domain: web
path: web/generic/auth
technique: logout-session-not-destroyed
aliases:
- 退出登录会话未销毁
- logout 会话残留
- session_destroy 缺失
- 注销后 Cookie 仍有效
- 会话失效失败
tags:
- web
- auth
- session
- logout
- cookie
- session-invalidation
- broken-authentication
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:38:47+08:00'
  notes: 本篇无本地图片（外链未下载），按 content.md 0x04 核对：原文 switch 代码 Low=// Do nothing、Medium=session_destroy()、High=$_SESSION=array()+session_destroy() 与卡内三档对照逐字一致；Low 注销后重新加载 ba_logout.php 仍有效与卡内 PoC 一致。修正两处：删除不准确的 session-fixation 标签（改为 session-invalidation）；改写「只清 $_SESSION 仍可复用」的不准确表述（认证数据已清，风险在 Cookie 过期而服务端会话存活可重放旧 Session ID，以及残留会话配合固定/写入点）。dedup 推荐 merge 仅命中自身 draft，其余候选为会话签发/预填类不同链（related 0.86-0.89），保留；dup-scan 无涉及本卡 pair。未验证点：未在本机复测 bWAPP；未设 affected_versions。
---

## 一句话结论

注销流程若只在客户端删除 Cookie 或什么都不做，而没有在服务端 `session_destroy()`/撤销会话，退出登录后原会话标识仍然有效；任何持有该 Cookie 的人（共享电脑上的下一位用户、已窃取 Cookie 的攻击者）可在注销后继续访问已认证页面。

## 原理

- **会话状态在服务端**：PHP/Java/Servlet 等会话机制用 Cookie 中的 Session ID 关联服务端会话数据。只要服务端会话文件/内存未删除，Session ID 就继续对应“已登录”状态，与浏览器是否还保存 Cookie 无关。
- **注销的正确实现**：`session_unset()`/清空 `$_SESSION`、`session_destroy()` 删除服务端会话、使客户端 Cookie 过期（`setcookie(session_name(), '', time()-1)`），必要时再重定向。只做页面跳转或前端清除是不完整的。
- **原文三档对照**（bWAPP Logout Management）：
  - Low：注销分支 `// Do nothing`——会话完全保留，注销后重新加载原 URL 仍是登录状态；
  - Medium：仅 `session_destroy()`——服务端会话销毁，需重新登录；
  - High：先 `$_SESSION = array()` 再 `session_destroy()`——清空变量后销毁会话，需重新登录。
- **为什么是安全问题**：注销的语义是“结束本次认证”。若服务端仍认可原 Session ID，注销就只剩 UI 效果；在公共/共享终端，下一位使用者可用浏览器历史或恢复的 Cookie 直接进入前一位用户的账户；在 Cookie 被窃取的场景，受害者注销也无法把攻击者踢下线，失去唯一自救手段。
- **影响**：会话劫持/账号未授权访问；结合 XSS/网络嗅探获得 Cookie 后可长期复用，直到会话自然过期。

## 触发条件

- 应用注销逻辑缺失或仅客户端处理：没有 `session_destroy()`、没有撤销服务端 token、没有将 Cookie 过期。
- 会话 Cookie 在注销后仍被服务端接受（未加入黑名单/未轮换会话密钥）。
- 攻击者能获得注销前的 Session ID（共享设备、备份、XSS、抓包、日志泄露等）。

## 利用步骤

1. 以受害者身份登录，记录浏览器/请求中的 Session Cookie（如 `PHPSESSID=...`）。
2. 点击“退出登录”或请求注销 URL（`/logout`、`/ba_logout.php`），观察响应与后续跳转。
3. 使用步骤 1 记录的原 Cookie，直接请求一个需要登录的页面（后台、个人中心、原注销 URL）。
4. 若响应仍是已认证内容（未跳转登录页），说明服务端会话未销毁；对比 Medium/High 实现应返回登录页。
5. 在共享终端场景演示：注销后恢复 Cookie 仍可进入账户；或在双浏览器中一端注销、另一端继续操作。

## PoC

```bash
# 1) 登录后保存 Cookie
curl -c cookies.txt -d "login=user&password=pass&security_level=0" http://target/login.php

# 2) 正常注销（应用跳转到登录页，但服务端会话可能仍在）
curl -b cookies.txt http://target/ba_logout.php

# 3) 用注销前的 Cookie 访问需要认证的页面
curl -b cookies.txt http://target/ba_logout.php
#    或
curl -b cookies.txt http://target/portal.php
# 仍返回已登录内容 → 注销未使会话失效
```

对照 Medium/High 实现（`session_destroy()` / `$_SESSION = array(); session_destroy();`）时，第 3 步应被重定向到登录页。

## 变体与关联

- **变体（实现层）**：只让 Cookie 过期/前端清除而不销毁服务端会话时，攻击者可手工重放旧 Session ID；只清 `$_SESSION` 不 `session_destroy()` 时认证数据已清但会话 ID/文件残留，若存在会话固定或会话属性写入点仍可被利用——完整做法是清空变量、`session_destroy()` 并轮换 Session ID。
- **变体（Token/JWT）**：注销只删前端 localStorage 的 JWT，服务端未做撤销/黑名单，旧 JWT 在过期前仍可用；与“删除用户后缓存 JWT 仍可登录”同属服务端状态未同步。
- **关联**：[[web-generic-auth-deleted-user-cached-jwt-still-login]]（删除用户未撤销缓存 JWT，认证残留）、[[web-generic-auth-2fa-code-bruteforce-macro-relogin-session-rule]]（会话注销与重新登录的对抗）、[[web-generic-auth-session-attribute-prefill-public-endpoint-bypass]]（会话属性写入导致鉴权绕过）。
- **边界**：服务端正确 `session_destroy()` 并过期 Cookie、会话 ID 轮换、token 黑名单/短 TTL 时失效；仅“注销后页面仍可访问静态资源”不算漏洞。

## 检测与防御

- **修复**：注销时服务端销毁会话（PHP `session_unset()+session_destroy()`，Java `session.invalidate()`），客户端清除/过期 Cookie；对 JWT/token 维护撤销列表或使用短有效期 + 刷新令牌轮换。
- **加固**：登录成功时轮换 Session ID（防会话固定）；Cookie 设置 `HttpOnly`、`Secure`、`SameSite`；敏感操作重新认证。
- **检测**：注销后旧 Session ID 仍能访问受保护页面；同一 Session ID 在注销后再次出现；账号登出后仍有请求携带旧 Cookie；会话管理审计（session 生命周期、轮换、撤销）。
