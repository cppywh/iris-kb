---
id: web-generic-sqli-xff-sms-failure-log-insert
title: X-Forwarded-For 写入短信失败日志 INSERT：触发短信天级流控后日志落库导致报错注入
type: scenario
domain: web
path: web/generic/sqli
technique: xff-sms-failure-log-insert-sqli
aliases:
- XFF 短信日志注入
- 短信流控触发日志注入
- jd_system_log 注入
- 阿里云短信 BUSINESS_LIMIT_CONTROL 注入
- 请求头日志落库注入
tags:
- sqli
- x-forwarded-for
- http-header
- sms
- log
- mysql
- error-based
- updatexml
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:36:00+08:00'
  notes: 已对照原文与截图核对；XFF payload 1' or updatexml(1,concat(0x1,user()),1) and '1'='1 与 img11 一致，仅在触发阿里云天级流控 isv.BUSINESS_LIMIT_CONTROL 后的失败日志INSERT分支执行，log_ip直拼、1105 XPATH root@localhost、jd_system_log 列名与值均与img11一致；阿里云1条/分钟5条/小时10条/天(每号40条/天)与img12一致。已在PoC注明接口路径为示意；与通用卡 web-generic-sqli-http-header-injection 的差异为失败日志分支触发条件，判new成立
---

## 一句话结论

手机号验证接口调用阿里云短信服务，发送失败（如同号码超过天级流控 `isv.BUSINESS_LIMIT_CONTROL`）时后端会把失败信息写入 `jd_system_log` 表，其中 `log_ip` 直接取请求头 `X-Forwarded-For` 原样拼接进 `INSERT ... VALUES (...)`；把 XFF 改为 `1' or updatexml(1,concat(0x1,user()),1) and '1'='1`，在触发流控后的失败日志落库路径上即可报错注入，错误页回显 `XPATH syntax error: '☐root@localhost'`。关键点是该注入只在「短信发送失败→写日志」分支执行，正常发送成功不会命中，需要先人为制造失败。

## 原理

- **SQL 出现的位置**：原文错误页直接给出了完整语句：
  `INSERT INTO jd_system_log (log_url, log_type, log_user, log_time, log_ip, log_sql, log_status, log_message) VALUES ('短信','短信','16',...,'<XFF>','阿里大于telephone:...;code:...','2','15;Remote service error;isv.BUSINESS_LIMIT_CONTROL;...')`
  `log_ip` 的值就是 `X-Forwarded-For`，前后用单引号包裹，没有转义；`'1' or updatexml(...) and '1'='1` 闭合字符串后把报错函数带进 VALUES 列表。
- **为什么平时看不到注入**：这条 INSERT 是短信发送失败时的审计日志，只有在短信网关返回错误（含天级流控）后才执行。原文先对同一手机号反复请求验证码，触发阿里云「对同一个手机号码发送短信验证码支持 1 条/分钟、5 条/小时、10 条/天」的天级流控，业务收到 `BUSINESS_LIMIT_CONTROL` 后写入失败日志，XFF 才进入 SQL。
- **报错注入可行性**：接口把数据库异常直接输出到错误页（`1105:XPATH syntax error: '☐root@localhost'`），`updatexml(1,concat(0x1,user()),1)` 的非法 XPath 把 `user()` 结果带出；同理由可换成 `database()`、`version()`、子查询等。
- **请求头是盲区**：业务/WAF 通常只检查 GET/POST 参数，`X-Forwarded-For` 常被当作可信的客户端 IP 直接落库；日志表 INSERT 又是「后台记录」逻辑，开发者容易忽略参数化。
- **利用条件叠加**：需要同时满足 ①短信发送失败分支会落库；②落库 SQL 拼接 XFF；③错误回显可见（或可布尔/时间盲注）；④能触发失败（天级流控、错误号码、网关异常等）。
- **危害**：任意 SQL 表达式执行（以日志写入账号权限），可报错/布尔/时间盲注拖库；若日志表与其他数据同库，可进一步读取用户表、管理员表。原文只验证到 `user()` 回显，未继续拖库。

## 触发条件

- 目标存在调用阿里云（或其他有频率限制的）短信服务的验证码接口，且发送失败时会写系统日志表。
- 日志 SQL 使用字符串拼接并把 `X-Forwarded-For`（或 `X-Real-IP`、`User-Agent`）原样写入。
- 数据库错误信息会回显到响应（原文错误页含完整 SQL 与 XPath 错误），或可用布尔/时间盲注观察。
- 能触发短信发送失败：对同一手机号超频触发天级流控（阿里云默认验证码 1 条/分钟、5 条/小时、10 条/天），或制造网关侧错误。
- WAF/过滤未覆盖请求头。

## 利用步骤

1. 找到手机号验证/绑定接口，正常请求验证码，抓包确认请求头与服务端响应。
2. 对同一手机号连续请求直到触发阿里云天级流控（响应/日志出现 `isv.BUSINESS_LIMIT_CONTROL`）。
3. 在触发流控后的请求中把 `X-Forwarded-For` 改为注入 payload：`1' or updatexml(1,concat(0x1,user()),1) and '1'='1`。
4. 观察响应：原文错误页返回 `1105:XPATH syntax error: '☐root@localhost'`，并在错误页中看到拼入 XFF 的完整 INSERT 语句，确认注入。
5. 替换 `user()` 为 `database()`、`@@version`、`(select group_concat(table_name) from information_schema.tables where table_schema=database())` 等逐层读取；若报错被禁用，改用布尔/时间盲注。
6. 注意每次注入都需让短信发送处于失败分支（流控持续存在）；流控按号码/天计算，可换号码或等待窗口。

## PoC

```http
POST /index.php/index/sendcode HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
X-Forwarded-For: 1' or updatexml(1,concat(0x1,user()),1) and '1'='1

phone=18888888888
```

（接口路径与参数名为示意，按目标站点实际的短信验证码接口调整。）

触发流控后响应中的错误页（原文节选）：

```text
1105:XPATH syntax error: '☐root@localhost'
[ SQL语句 ] : INSERT INTO `jd_system_log` (`log_url`,`log_type`,`log_user`,`log_time`,`log_ip`,`log_sql`,`log_status`,`log_message`) VALUES ('短信','短信','16',...,'1' or updatexml(1,concat(0x1,user()),1) and '1'='1','阿里大于telephone:18888888888;code: 555;content:code:563925;','2','15;Remote service error;isv.BUSINESS_LIMIT_CONTROL;触发号码天级流控Permits:40;...')
```

## 变体与关联

- [[web-generic-sqli-http-header-injection]]：请求头 SQL 注入通用卡（User-Agent/XFF/Cookie/Referer 进入日志落库或查询）；本卡是其「只在第三方短信失败日志分支落库」的具体触发变体，必须先制造短信失败才能命中。
- [[web-generic-sqli-lylme-client-ip-insert-timeblind]]：同为客户端 IP 写入日志/表的插入型注入，可参考报错不可用时的盲注改造。
- 变体：`X-Real-IP`、`User-Agent`、`Referer` 也可能被写入同一日志表；错误路径的日志（支付回调失败、邮件失败、风控拦截）都可能只在特定失败分支执行，审计时应覆盖所有失败日志写入点。
- 边界：短信接口不写日志、日志写入参数化、错误页不显示 SQL、无法触发失败分支或 WAF 拦截请求头时失效。

## 检测与防御

- 修复：所有日志落库使用参数化查询；`X-Forwarded-For` 只取可信代理链最右地址并做 IP 格式校验，禁止原样拼 SQL。
- 加固：生产关闭数据库错误回显，统一错误页；短信接口做频率限制与号码黑名单，避免攻击者用流控触发失败日志；WAF 覆盖请求头中的 SQL 关键字/报错函数。
- 检测：请求头中出现 `updatexml`、`extractvalue`、`concat(0x`、`SLEEP`、注释符；错误页/数据库日志出现含 XFF 的 INSERT 语句；同一号码高频请求短信验证码触发 `BUSINESS_LIMIT_CONTROL` 后紧接异常请求头。
