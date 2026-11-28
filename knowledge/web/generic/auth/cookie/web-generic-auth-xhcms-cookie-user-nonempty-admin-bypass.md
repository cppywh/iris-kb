---
id: web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass
title: 熊海CMS 后台 checklogin 仅判断 Cookie user 是否为空：设置 user=任意值即可绕过登录进入后台
type: scenario
domain: web
path: web/generic/auth/cookie
technique: xhcms-cookie-user-nonempty-admin-bypass
aliases:
- 熊海CMS 后台越权
- xhcms Cookie 绕过
- checklogin 只判空
- Cookie user=admin
- 后台登录绕过
tags:
- php
- auth-bypass
- cookie
- session
- cms
- source-audit
- xhcms
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:19:16+08:00'
  notes: 已对照原文与19张图核对；checklogin.php 仅判 $_COOKIE['user'] 非空、无 user 跳登录(img13-14)、加 user=admin 进控制台(img15)一致；与既有 xhcms editsoft SQLi 卡中作为前置的 checklogin 片段有内容重叠，但本卡为独立鉴权绕过场景(不同 path/technique)且原文单独演示，判并列保留；原文环境 PHP 7.4.3/5.6.9/MySQL 5.7.26 为搭建环境未设 versions
---

## 一句话结论

熊海CMS 的后台鉴权文件 `inc/checklogin.php` 只读取 `$_COOKIE['user']` 并判断其是否为空串：为空就跳回登录页，非空就直接放行，既不校验 Cookie 的签名/来源，也不与任何服务端会话或管理员记录比对；攻击者手工添加 `Cookie: user=admin`（任意非空值均可）即可跳过后台登录，直接访问管理功能。

## 原理

- 鉴权代码原文：
  ```php
  <?php
  $user=$_COOKIE['user'];
  if ($user==""){
  header("Location: ?r=login");
  exit;
  }
  ?>
  ```
- 安全前提被违反：身份认证必须由服务端可信状态（Session、签名 Token、数据库校验）决定。这里把「是否登录」完全交给客户端可控的 Cookie 值，攻击者可任意设置；非空即通过，等于没有认证。
- 为什么能直接进管理页：`admin/index.php` 本身是单入口，被 `?r=` 包含的后台功能文件 `require '../inc/checklogin.php'`；只要请求带上非空 `user` Cookie，`checklogin.php` 不跳转，功能文件继续执行。原文实测添加 `user=admin` 后直接进入控制台并显示管理员 `admin`。
- 影响放大：进入后台后可访问所有管理功能（内容管理、资料设置、栏目管理等），而这些功能本身还有大量无过滤 SQL、存储型 XSS、任意删除接口（GET 且无 CSRF Token），因此该 Cookie 伪造是整站接管的入口。
- 与「记住我」等功能无关：代码没有比对 Cookie 值与数据库中的用户名/Token，甚至不要求该值对应真实账号；`user=1`、`user=admin` 等任意非空串效果相同。

## 触发条件

- 目标为熊海CMS/xhcms，`admin/` 目录可访问，后台功能文件 `require '../inc/checklogin.php'`。
- 目标未额外部署统一认证/网关；Web 服务器不限制手工 Cookie。
- 无需任何账号口令（若系统已改造成 Session 校验则失效）。

## 利用步骤

1. 访问 `http://target/admin/index.php`，会跳转到 `?r=login` 登录页。
2. 用 Burp 等工具抓取任意后台请求，在 `Cookie` 头中加入 `user=admin`（或任意非空值）。
3. 重新请求 `http://target/admin/index.php`（或 `admin/?r=index`），响应返回管理控制台，右上角显示当前身份。
4. 之后携带同一 Cookie 访问各后台功能：内容列表 `admin/?r=wzlist`、软件列表 `admin/?r=softlist`、资料设置 `admin/?r=manageinfo` 等。
5. 组合利用：后台多处 GET 删除接口无 CSRF Token（如 `admin/?r=wzlist&delete=18`），拿到伪造 Cookie 后可直接执行删除；后台 SQL 注入与存储型 XSS 也可进一步利用。

## PoC

```http
GET /admin/index.php HTTP/1.1
Host: target
Cookie: user=admin
```

（原请求不带 `user` 时被重定向到登录页；加入该 Cookie 后直接返回后台控制台。任意非空值均可，`admin` 只是示例。）

## 变体与关联

- 同类「Cookie 值存在即登录」模式见 [[web-generic-auth-xinxiang-oa-cookie-existence-login-bypass]]，本卡为熊海CMS 的具体落点。
- 同 CMS 的 LFI 点 `admin/index.php?r=...` 也依赖该鉴权文件：`Cookie: user=<非空>` 即可访问需登录的后台包含页，见 [[web-php-file-inclusion-xhcms-single-entry-r-param-traversal]]、[[web-php-file-inclusion-xhcms-index-r-param-path-truncation]]。
- 同 CMS 的后台 SQL 注入（登录、editsoft、install 等）在已绕过后台鉴权后可直接利用，见 [[web-generic-sqli-xhcms-multi-point-updatexml-error-injection]]、[[web-generic-sqli-xhcms-editsoft-install-union-error-injection]]。
- 变体：Cookie 名/值可能被改成 `admin=1`、`islogin=1` 等类似判空逻辑；审计时搜索所有 `$_COOKIE[...]` 直接参与 `if` 判断的鉴权文件。
- 边界：若站点在前面加了 Nginx `auth_request`、统一 SSO，或代码改为 `$_SESSION` 校验，该绕过失效。

## 检测与防御

- 修复：后台鉴权改用服务端 Session（`$_SESSION['admin_id']`）并在每个请求校验角色；Cookie 只保存不可伪造的随机会话 ID，设置 `HttpOnly`、`Secure`、`SameSite`。
- 若必须用 Token Cookie，必须做 HMAC 签名并校验过期时间，禁止把用户名等身份信息明文放在 Cookie 里直接判空。
- 检测：审计日志中「未经过登录接口却直接访问 admin 功能」的请求；同一会话突然出现管理员身份；请求中 `user` Cookie 与登录记录不匹配；对后台删除等敏感操作做二次确认。
- 加固：后台目录限制来源 IP/加二次认证；移除或重构所有「Cookie 值非空即通过」的 checklogin 逻辑。
