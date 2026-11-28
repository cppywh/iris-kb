---
id: web-generic-xss-xhcms-contact-reflected-manageinfo-stored
title: 熊海CMS 前台 contact 的 page 参数反射型 XSS 与后台资料设置 manageinfo 多字段存储型 XSS：addslashes 不防 HTML 输出
type: scenario
domain: web
path: web/generic/xss
technique: xhcms-addslashes-reflected-stored-xss
aliases:
- 熊海CMS 反射型 XSS
- 熊海CMS 存储型 XSS
- xhcms contact page XSS
- manageinfo 存储 XSS
- addslashes 不防 XSS
tags:
- php
- xss
- reflected-xss
- stored-xss
- addslashes
- cms
- source-audit
- xhcms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:19:18+08:00'
  notes: 已对照原文与截图核对；contact page 参数 addslashes 后直 echo 反射弹窗(img11)、manageinfo POST 多字段无过滤 UPDATE 入库并回显弹窗(img12)均一致；与同 CMS adset textarea 卡为不同输出点；原文环境版本属搭建环境未设 versions
---

## 一句话结论

熊海CMS 的 `files/contact.php` 把 `$_GET['page']` 经 `addslashes` 后直接 `echo` 输出，`addslashes` 只转义引号/反斜杠/NUL、不做 HTML 编码，`?r=contact&page=<img src=1 onerror=alert(/xss/)>` 即触发反射型 XSS；后台 `admin/files/manageinfo.php` 的资料设置把 `user/name/img/mail/qq` 等 POST 字段无过滤写入 `manage` 表并在页面回显，`name` 等字段提交 `<img src=1 onerror=alert(/xss/)>` 形成存储型 XSS。两者都是把「防 SQL 注入的函数」误当成「防 XSS」。

## 原理

- 反射型：`$page=addslashes($_GET['page']);` 之后在模板 `<?php echo $page?>` 原样输出。`addslashes` 的预定义字符只有单引号、双引号、反斜杠与 NUL，`<`、`>`、`/`、空格等 HTML/JS 关键字符完全不受影响；`<img src=1 onerror=...>` 不依赖引号闭合，因此顺利进入 HTML 并执行。
- 存储型：`admin/files/manageinfo.php` 接收 `$user/$name/$img/$mail/$qq` 等 POST 参数后直接拼进 `UPDATE manage SET ...`，没有 `htmlspecialchars`/白名单；值持久化到数据库后，在资料设置页回显时未做输出编码，浏览器把 `<img onerror>` 当作标签执行。即「入库过滤」与「输出编码」都没有做，形成持久化攻击面。
- 为什么 addslashes 无效：它面向 SQL 字符串字面量转义，不改变 HTML 解析；用它对 XSS 输入做过滤属于「用错过滤器」。即使它把引号转义了，无引号的 `<img src=x onerror=...>`、`<svg onload=...>` 等向量也不需要引号。
- 后台存储型的影响面：管理员打开资料设置页即触发；若与其他后台功能（用户列表、留言管理）共用输出点，还可能影响多个页面。原文为单管理员 CMS，存储型 XSS 主要用于攻击管理员/后台会话。
- 触发路径：反射型无需登录；存储型需要先进入后台资料设置（可结合同 CMS 的 Cookie 鉴权绕过 `Cookie: user=<非空>`），或由已登录管理员操作触发。

## 触发条件

- 目标为熊海CMS/xhcms，`?r=contact` 页面可访问（反射型）；后台 `?r=manageinfo` 可访问（存储型）。
- PHP 输出页面未使用 `htmlspecialchars`、模板引擎自动转义或 CSP。
- 反射型无需认证；存储型需后台访问权限，可利用 Cookie 判空鉴权缺陷绕过。

## 利用步骤

1. 反射型：访问 `http://target/?r=contact&page=<img src=1 onerror=alert(/xss/)>`，页面弹出 `/xss/`，确认 `page` 参数原样输出。
2. 存储型：进入后台「资料设置」`admin/?r=manageinfo`，在「名称」等字段填入 `<img src=1 onerror=alert(/xss/)>` 并保存。
3. 保存成功后页面回显该字段即触发弹窗；刷新/再次打开资料设置页仍会触发（已入库）。
4. 实战化：把 `alert` 换成窃取 Cookie/发起后台操作的 JS；由于后台存在大量 GET 删除接口且无 CSRF Token，存储型 XSS 可代替 CSRF 直接操作后台。

## PoC

```http
GET /?r=contact&page=%3Cimg%20src%3D1%20onerror%3Dalert(/xss/)%3E HTTP/1.1
Host: target
```

```http
POST /admin/?r=manageinfo HTTP/1.1
Host: target
Cookie: user=admin
Content-Type: application/x-www-form-urlencoded

save=1&user=admin&name=%3Cimg%20src%3D1%20onerror%3Dalert(/xss/)%3E&password=&password2=&img=&mail=1%40t.com&qq=1
```

（原文截图：contact 页面与后台资料设置页均弹出 `/xss/` 对话框。）

## 变体与关联

- [[web-generic-xss-xhcms-adset-ad1-textarea-breakout]]：同 CMS 的后台广告设置 textarea 闭合型存储 XSS，本卡是前台 contact 反射与后台资料设置存储两个不同输出点。
- 同 CMS 的 Cookie 鉴权绕过见 [[web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass]]，可让攻击者无需口令进入 manageinfo 写入存储型 XSS。
- 通用模式：`addslashes`/`mysql_real_escape_string` 只防 SQL，不防 HTML；审计时把「入库前的 SQL 转义」与「输出前的 HTML 编码」分开检查。
- 变体：无引号向量 `<svg onload=alert(1)>`、`<img src=x onerror=...>`；若目标有 CSP，需要结合 JSONP/上传等绕过。

## 检测与防御

- 输出编码：所有回显到 HTML 的位置使用 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')` 或模板自动转义；不要用 `addslashes` 代替。
- 输入校验：对 `page` 参数做白名单（只允许预定义页面名），后台资料字段限制字符集与长度。
- 存储型：入库前做类型/长度校验，输出时统一编码；对管理页面增加 CSP、Cookie `HttpOnly`，降低 XSS 窃取会话的收益。
- 检测：请求参数中出现 `<script`、`onerror=`、`<svg`、`javascript:` 等特征；后台资料字段写入 HTML 标签；页面响应反射请求参数；对异常 XSS payload 的告警与审计。
