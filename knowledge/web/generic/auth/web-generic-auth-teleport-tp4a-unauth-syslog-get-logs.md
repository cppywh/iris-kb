---
id: web-generic-auth-teleport-tp4a-unauth-syslog-get-logs
title: Teleport 堡垒机（tp4a）系统日志接口未鉴权：/system/get-logs 不带会话即可读取登录日志（用户名、来源 IP、消息）
type: scenario
domain: web
path: web/generic/auth
technique: teleport-tp4a-unauth-syslog-get-logs
aliases:
- 堡垒机未授权日志接口
- /system/get-logs 未授权访问
- DoGetLogsHandler 缺少权限校验
- tp4a 系统日志泄露
- Teleport 日志信息泄露
tags:
- web
- auth
- access-control
- missing-auth
- python
- tornado
- teleport
- bastion
- info-disclosure
- user-enumeration
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V806
  verified_at: '2026-11-15T07:36:45+08:00'
  notes: 已对照原文图20-25核对：DoGetLogsHandler 无 check_privilege/_is_login 判断，图23/24 证明带/不带 Cookie 均返回 code 0 与 syslog 数据（total 113、admin/juju 用户名与 client_ip），PoC args 结构与截图一致；get_logs 中 log_user_name 拼接 SQL 仅代码层面、无 payload/回显，卡内已如实标注。原文仅分析环境3.5.6-rc6，未设versions。
---

## 一句话结论

Teleport 堡垒机（tp4a）的系统日志接口 `/system/get-logs`（`system.DoGetLogsHandler`）没有像同系统其他 Handler 那样调用 `check_privilege` 做权限校验，框架基类也不强制登录；攻击者不带任何 Cookie 直接 POST 分页/过滤参数，即可拿到系统登录日志 JSON，包含用户名、来源 IP、时间与日志消息，可用于账户枚举与内网探测信息收集。

## 原理

- 该系统的 Tornado 业务 Handler 普遍继承 `app.base.controller.TPBaseHandler`/`TPBaseJsonHandler`，但登录鉴权并不在框架基类统一完成，而是由各 Handler 自行调用 `self.check_privilege(<权限位>)`（同文对比的 `DoRoleRemoveHandler` 等都有该调用）。
- `DoGetLogsHandler.post` 中没有 `check_privilege`，也没有 `self._user['_is_login']` 判断，直接解析 `args`（`filter`/`order`/`limit`）并调用 `app.model.syslog.get_logs` 查询 `syslog` 表，最后以 JSON 返回。
- 因此未认证请求会正常命中查询逻辑并返回数据；服务端只是顺带为该请求新建了一个会话（响应带 `Set-Cookie`），并不影响数据返回。
- 日志内容包含 `user_name`、`client_ip`、`log_time`、`message` 等字段（如“登录失败，用户 xxx 不存在”），可据此枚举有效用户名、确认管理员账号、摸底来源 IP 与访问时间规律。

## 触发条件

- 目标为该 Tornado 代码结构的 Teleport/tp4a 版本（文章分析环境 3.5.6-rc6），且该 Handler 未加统一鉴权中间件。
- 攻击者可访问堡垒机 Web 端口（默认 7190）。
- 无需任何账号或会话。

## 利用步骤

1. 直接向 `/system/get-logs` 发送 POST 请求，`args` 传合法 JSON（空 filter、log_time 倒序、分页参数），不带 Cookie。
2. 观察响应：`code` 为 0 且 `data.total`、`data.data` 含日志数组即为未授权命中。
3. 遍历分页与 `filter` 提取用户名清单、登录失败记录、来源 IP，为后续口令喷洒/社工提供目标。
4. 若接口返回 `Set-Cookie` 但不影响数据，说明服务端新建了匿名会话，鉴权缺失已确认。

## PoC

```http
POST /system/get-logs HTTP/1.1
Host: TARGET:7190
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest

args={"filter":{},"order":{"name":"log_time","asc":false},"limit":{"page_index":0,"per_page":25}}
```

响应（原文截图，未带 Cookie 仍返回数据）：

```json
{"code":0,"message":"","data":{"page_index":0,"total":113,"data":[{"id":113,"user_name":"admin","user_surname":"admin","client_ip":"192.168.87.1","code":0,"log_time":1663204119,"message":"..."}]}}
```

## 变体与关联

- 接口的 `filter` 支持按用户名过滤；模型层 `get_logs` 中把 `log_user_name` 的值直接以 `'l.user_name="{}"'.format(...)` 拼进 WHERE 子句（双引号闭合即可注入）。原文只给出该代码片段，未给出注入 payload 与回显验证，本卡不把该 SQL 注入作为已打通利用链。
- 同类模式：Handler 层逐个手写鉴权时，任何漏掉 `check_privilege` 的接口都会成为未授权入口；审计时应全量比对路由与鉴权调用，而非只盯高风险功能。
- 关联：[[web-generic-auth-teleport-tp4a-password-null-login-bypass]]（同产品登录绕过，可把日志泄露出的用户名直接用于登录）。同类“前台接口缺失登录检查”可参考 [[web-generic-sqli-xinxiang-oa-missing-checklogin-like-injection]]。

## 检测与防御

- 检测：`/system/get-logs` 等接口在无 `_sid` 会话 Cookie 的请求下返回 `code:0` 与日志数据；同一 IP 高频翻页拉取日志。
- 防御：把登录与权限校验下沉到框架基类/中间件，默认拒绝未认证请求，Handler 只能显式放开白名单；对日志接口加最小权限位（审计员及以上）；网关侧统一鉴权并记录异常访问；日志查询使用参数化 SQL（同时消除拼接注入面）。
