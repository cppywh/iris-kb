---
id: web-php-framework-thinkphp-runtime-log-activation-token-sms-code-reuse
title: ThinkPHP 运行日志泄露激活 token 与短信验证码：任意账号激活与任意手机号绑定
type: scenario
domain: web
path: web/php/framework
technique: thinkphp-runtime-log-sensitive-token-code-reuse
aliases:
- ThinkPHP 日志泄露激活码
- runtime 日志 accessToken
- 日志泄露短信验证码
- 任意账号激活
- 任意手机号绑定
- ThinkPHP3 Application Runtime Logs
tags:
- php
- thinkphp
- information-disclosure
- log
- auth-bypass
- account-activation
- sms-code
- cms
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:35:58+08:00'
  notes: 已对照原文与20张图核对；TP3报错页(img01)、Application/Runtime/Logs 日志可读(img02)、edu.cn邮箱注册(img03/07)、日志中accessToken ec0bd08d54df3d800d649a6abc277eb8(img08)、激活链接(img06/09)、日志中15151515151与602680(img14)、任意手机号绑定(img13/10)均一致；每隔几分钟日志自动删除已注明。与既有卡 web-php-framework-thinkphp-runtime-log-web-exposure-app-debug 为同一日志暴露sink(该卡为TP5 runtime/log，止于读SQL/连接串/参数)，本卡是新成立的二次利用链(TP3路径+token/SMS code复用任意激活/绑手机)且显式引用该卡，判并列保留，非重复卡；原文无应用名与受影响版本，未设versions
---

## 一句话结论

基于 ThinkPHP3 的站点把调试日志写到 Web 可访问的 `Application/Runtime/Logs/<模块>/<年_月_日>.log`，日志里记录了包含注册激活 `accessToken` 与短信验证码的 SQL 语句；攻击者用任意符合后缀要求的学校邮箱注册后，直接从日志读出激活 token 拼出 `/index.php/activation?accessToken=...` 完成激活（无需控制该邮箱），再对任意手机号发起短信验证并从日志读出验证码，即可把任意手机号绑定到自己的账号。日志每隔几分钟会被自动清理，需要在时间窗口内读取。

## 原理

- **日志路径可预测且可直读**：ThinkPHP3 默认把运行日志写到项目目录 `Application/Runtime/Logs/<模块>/<YY_MM_DD>.log`，若 Web 服务器未禁止访问 `Application`/`Runtime` 目录，匿名用户可直接 GET 到当天日志；原文先通过「URL 后随便加字符报无法加载模块」确认框架为 ThinkPHP3，再访问默认日志路径成功读到内容。
- **日志记录 SQL 明文**：调试/日志级别下框架会记录执行的 SQL 语句。用户注册时 `INSERT INTO ... (..., accessToken, ...) VALUES (...)` 的完整语句进入日志（原文日志中可见 `accessToken 'ec0bd08d54df3d800d649a6abc277eb8'`）；手机验证时 `INSERT/UPDATE` 语句里的手机号与短信验证码（如 `'15151515151', '602680'`）同样进入日志。
- **激活流程只用 token 不校验邮箱归属**：注册表单只要求邮箱后缀为学校域名（`@xxx.edu.cn`），激活链接为 `http://<site>/index.php/activation?accessToken=<token>`；token 从日志泄露后，攻击者不需要登录对应邮箱，就能激活任意注册的账号。
- **短信验证码同样从日志泄露**：向任意手机号请求验证码后，后端把手机号与验证码写入日志/数据库的 SQL 被记录，攻击者读到验证码即可提交绑定，实现「任意手机号绑定」；若站点用手机号做登录/找回，可进一步接管他人账号。
- **清理窗口**：原文备注日志每隔几分钟自动删除一次，说明有定时清理/日志轮转；泄露是短时窗口但可脚本轮询读取，不影响利用。
- **为什么是漏洞**：日志目录属于运行产物，不应对外可读；同时把激活 token、短信验证码等认证类秘密以明文写入日志，属于「敏感数据落入低权限通道」，两者叠加把信息泄露升级为账号/身份操作。

## 触发条件

- 目标为 ThinkPHP3 应用，`Application/Runtime/Logs/` 可被 Web 直接访问（无 Nginx/Apache deny 规则），日志文件按日期命名且可枚举。
- 应用开启调试/详细日志，日志中记录 SQL 语句（默认调试模式下常见）。
- 站点存在邮箱注册激活流程（token 写入数据库）和/或短信验证码绑定手机流程。
- 注册只校验邮箱后缀、激活只校验 token；手机验证码提交接口未限制只能绑定本人已持有号码。
- 攻击者能在日志被清理前访问到对应日期/模块的日志文件。

## 利用步骤

1. 在任意 URL 后追加随机字符，页面报「无法加载模块: xxx」并泄露路径，确认 ThinkPHP3 与 `Application` 目录位置。
2. 访问 `http://target/Application/Runtime/Logs/<模块>/<YY_MM_DD>.log`（原文形式 `Application/Runtime/Logs/控制器/年份_月份_日期.log`），确认日志可读并观察清理频率。
3. 用任意 `@学校域名.edu.cn` 邮箱提交注册（表单只校验后缀），触发注册 SQL；立即刷新日志，在 `INSERT INTO ...` 语句里找到 `accessToken` 值。
4. 构造 `http://target/index.php/activation?accessToken=<token>` 访问，页面提示激活成功；用注册的账号登录。
5. 在「用户身份信息 → 手机号码」处填写任意手机号并点击获取验证码；刷新日志，在 SQL 语句中找到该手机号对应的 `code`（原文为 6 位数字）。
6. 回到绑定页面填入验证码提交，完成任意手机号绑定。
7. 若日志清理很快，用脚本/Proxy 定时拉取日志并在关键字（`accessToken`、`phone`、`code`）上做增量匹配。

## PoC

```http
GET /Application/Runtime/Logs/Home/22_02_25.log HTTP/1.1
Host: target
```

日志中可检索到的注册 SQL 形态（原文）：

```text
[ SQL ] INSERT INTO `members` (..., `accessToken`, ...) VALUES ('2', 'edusrclalala@bjtu.edu.cn', '3', 'ec0bd08d54df3d800d649a6abc277eb8', ...)
```

```http
GET /index.php/activation?accessToken=ec0bd08d54df3d800d649a6abc277eb8 HTTP/1.1
Host: target
```

短信验证码泄露后的绑定请求（表单/接口名以实际站点为准）：

```http
POST /index.php/user/bindphone HTTP/1.1
Host: target
Cookie: <已登录会话>

phone=15151515151&code=602680
```

## 变体与关联

- [[web-php-framework-thinkphp-runtime-log-web-exposure-app-debug]]：同一日志暴露 sink 的通用卡（读 DB 连接串、SQL、请求参数）；本卡专门补充「日志中的激活 token/短信验证码被直接用于账号激活与手机绑定」的二次利用链，利用步骤与影响不同。
- 同站点其它漏洞：X-Forwarded-For 写入短信失败日志的 SQL 注入见 `web-generic-sqli-xff-sms-failure-log-insert`；文章本体的 UEditor XML 存储型 XSS 已由 [[web-generic-file-upload-ueditor-default-whitelist-xml-xss]] 覆盖。
- 变体：日志路径随 ThinkPHP 版本不同（TP5 为 `runtime/log/YYYYMM/DD.log`）；`single=true` 时为单文件；日志级别/清理策略不同只影响时间窗口。
- 变体：同类泄露还可能来自异常堆栈、调试页、SQL 慢日志、第三方日志平台；任何把 token/code 明文写入可读通道的设计都可按此链利用。
- 边界：日志被 deny、移到 Web 根外、关闭调试且不记 SQL、激活 token 与邮箱绑定校验、验证码一次性/短有效期、手机绑定要求原手机号确认时，对应步骤失效。

## 检测与防御

- 修复：Web 服务器显式禁止访问 `Application/`、`Runtime/`、`runtime/` 等目录；把日志目录移出 Web 根；生产关闭 debug 与 SQL 日志。
- 敏感数据治理：激活 token、短信验证码、密码等认证秘密禁止明文写入日志；必须记录时做掩码/哈希；token 一次性、短有效期并与邮箱/手机号绑定校验。
- 业务加固：注册激活除 token 外校验邮箱控制权（或限制邮箱域名白名单并验证邮箱存在）；手机号绑定限制短信发送频率、验证码错误次数与号码归属，绑定前要求原号码确认。
- 检测：Web 访问日志中出现对 `Application/Runtime/Logs/`、`runtime/log/`、`*.log` 的请求（尤其非管理 IP）；日志文件被外部下载；同 IP 在注册/绑手机后立即访问日志路径；短时间大量短信请求触发流控。
