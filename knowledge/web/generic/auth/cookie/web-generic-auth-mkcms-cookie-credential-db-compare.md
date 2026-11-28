---
id: web-generic-auth-mkcms-cookie-credential-db-compare
title: 后台鉴权直接拿 Cookie 里的账号与口令哈希比对数据库：验证码形同虚设与密文重放登入
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-credential-db-compare-auth
aliases:
- cms_check.php Cookie 登录
- Cookie 直接保存账号密码
- 后台密文登入
- 口令哈希 Cookie 重放
- 无视后台登录验证码
tags:
- php
- auth
- cookie
- credential-replay
- captcha-bypass
- bruteforce
- mkcms
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:13:34+08:00'
  notes: 已对照原文与图01-06核对：admin/cms_check.php 直接以 $_COOKIE['admin_name']、$_COOKIE['admin_password'] 拼 SQL 与 mkcms_manager 比对，失败才跳 cms_login.php，与卡内结论一致；密码为库内哈希直比、可绕过登录页验证码的推断与原文『可无视后台登入验证码』相符。dedup 除自身外均 related/new（其他为 Cookie 存在性判断、未签名标志等，非同链）。原文未标注版本，未设置 affected_versions。未验证点：后台路径名 cms_welcome.php 为示例，原文未列出具体后台页面。
---

## 一句话结论

mkcms 的每个后台页面都 include 的 `admin/cms_check.php` 不校验会话，而是把 Cookie 里的 `admin_name`、`admin_password` 直接拼进 SQL 与 `mkcms_manager` 表比对，比对成功即视为已登录；因此攻击者只要拿到（如 SQL 注入读出的）口令哈希，就能把哈希原样放进 Cookie 冒充管理员，或者直接以 Cookie 为载体绕过登录页验证码爆破口令。

## 原理

- **鉴权依据错位**：登录态本应由服务端会话（随机 Session ID + 服务端存储的身份）承载，这里却让客户端 Cookie 直接携带账号与口令（哈希）本身，检查脚本每次请求都执行 `select * from mkcms_manager where m_name = "'.$_COOKIE['admin_name'].'" and m_password = "'.$_COOKIE['admin_password'].'"`，结果非空就放行。
- **哈希即凭据**：`admin_password` 与库内 `m_password` 直接相等比较，说明 Cookie 里放的就是数据库存储的口令哈希（如 MD5）。哈希一旦通过 SQL 注入、备份泄露、日志等方式拿到，无需破解明文即可原样重放取得后台权限。
- **验证码只在登录表单处**：验证码由 `cms_login.php` 流程校验，而 `cms_check.php` 不涉及验证码；攻击者不经过登录页，直接请求任意后台页面并携带 Cookie 猜测值，即可绕开「每次登录尝试都要过验证码」的防爆破设计，把爆破面转移到一个无验证码、无频率限制的后台鉴权接口上。
- **为什么成立**：鉴权只做「Cookie 值 == 数据库值」的字符串比较，没有签名、没有服务端会话、没有绑定一次性随机数；客户端可任意设置 Cookie，等于把凭据验证这件服务端职责交给了攻击者可控的输入。

## 触发条件

- 后台公共检查文件（如 `admin/cms_check.php`）从 Cookie 读取账号与口令并直接拼 SQL 比对，而不是校验 Session。
- Cookie 中的口令值与数据库存储值相同（明文或哈希），攻击者可通过 SQL 注入、信息泄露、弱口令爆破等途径获得或猜测。
- 后台页面路径可枚举（如 `cms_welcome.php`、`cms_index.php`），且同样 include 该检查文件。

## 利用步骤

1. 审计/抓包确认后台鉴权来源：登录成功后响应 `Set-Cookie` 写入 `admin_name`、`admin_password`，且删除或伪造这些 Cookie 后访问后台页面会被踢回登录页，说明鉴权依赖它们。
2. **密文重放**：通过前台 SQL 注入等途径读出 `mkcms_manager` 表中的 `m_name` 与 `m_password`；不一定需要破解明文，直接把账号名与哈希分别填入 `admin_name`、`admin_password` Cookie。
3. 携带伪造 Cookie 直接 GET 后台首页（如 `/admin/cms_welcome.php`），响应返回后台页面而非跳转登录，即取得管理员权限。
4. **无验证码爆破**：若哈希不可得，可写脚本对后台页面持续提交 `admin_name`/`admin_password` Cookie 组合，以响应是否为登录页作为判定；该路径不经过 `cms_login.php`，验证码不参与校验。
5. 进入后台后结合模板编辑、上传等功能扩大为代码执行，或直接篡改站点内容。

## PoC

拿到口令哈希后重放（无需明文口令）：

```http
GET /admin/cms_welcome.php HTTP/1.1
Host: target
Cookie: admin_name=admin; admin_password=<m_password 字段值>
```

响应返回后台管理页面而非跳转 `cms_login.php`，即登录成功。

无验证码爆破的判定请求同理：保持 `admin_name=admin`，遍历 `admin_password` 猜值，以响应是否跳转登录页区分成败。

## 变体与关联

- 登录页本身还存在验证码弱比较问题（不请求验证码图片、`verifycode` 留空通过），见 [[web-generic-auth-captcha-unset-session-empty-bypass]]；本卡是绕过登录页、直接以 Cookie 走后台检查文件的另一条路径，二者可互为备选。
- 前置读哈希的注入点见 [[web-generic-sqli-mkcms-ucenter-stripslashes-active-reg]]。
- 同类「客户端权限标志直接决定身份」的可参照 [[web-generic-auth-admin-flag-client-parameter-cookie-session]]，但那张卡的标志是布尔 admin=1，本卡是完整的账号+口令哈希凭据。
- 口令哈希的获取与破解可结合 [[web-php-dujiaoka-admin-password-hash-reproduce]] 一类哈希复用思路。

## 检测与防御

- **改用服务端会话**：登录成功后生成高强度随机 Session ID，身份只存服务端；Cookie 仅保存无意义的会话标识并设置 HttpOnly/Secure/SameSite。
- **停止在 Cookie 中存凭据**：绝不下发账号、口令或口令哈希；`cms_check.php` 改为校验 `$_SESSION` 中的用户标识并配合权限表。
- **验证码须覆盖所有鉴权入口**：登录、后台鉴权、密码找回统一做服务端一次性校验与失败计数/锁定，防止换入口绕过。
- **检测**：关注访问后台页面时 `admin_name`/`admin_password` Cookie 的组合高频变化、缺少会话 Cookie 的请求，以及同一来源对后台路径的批量探测；发现口令哈希外泄时立即重置管理员口令并排查注入点。
