---
id: web-generic-websocket-jpom-userid-condition-auth-bypass
title: Jpom WebSocket userId 条件表达式解析导致握手认证绕过
type: scenario
domain: web
path: web/generic/websocket
technique: websocket-handshake-userid-condition-expression-auth-bypass
aliases:
- Jpom WebSocket 认证绕过
- ServerWebSocketInterceptor userId 绕过
- WebSocket 握手参数认证绕过
- CVE-2026-120201 WebSocket 入口
tags:
- java
- jpom
- websocket
- auth-bypass
- authentication
- hutool
- condition-expression
- cve-2026-120201
cve:
- CVE-2026-120201
severity: critical
confidence: medium
status: verified
affected_versions: Jpom v2.11.12
created: '2026-11-28'
updated: '2026-11-28'
verification:
  verified_by: AI独立复核（非文章作者）
  verified_at: '2026-11-28T04:33:12-08:00'
  notes: 复核全文与相关截图，确认握手查询参数进入共用checkUser且只证实认证阶段绕过，未将未证明的后续命令执行并入本卡。未运行PoC。
  unverified:
  - 截图中的对照响应部分细节依原文转录；未验证其他路由或部署形态的可利用范围。
---

## 一句话结论

Jpom v2.11.12 的 WebSocket 握手拦截器直接将 URL 的 `userId` 参数传入与 HTTP 认证共用的 `checkUser`，未做签名或会话绑定，导致同一条件表达式解析缺陷可从 WebSocket 入口触发认证绕过。

## 原理

`ServerWebSocketInterceptor.beforeHandshake` 从握手请求查询参数取得 `userId`，再调用 `userService.checkUser`。该函数把输入放入用户模型字段并交给 Hutool 条件查询；因此 `userId` 的业务语义（用户标识）与底层查询语义（可解析条件）不一致。文章通过握手后续处理类型差异作对比：条件型输入进入了后续 handler 判断，而真实用户名按密码字段查询反而无法命中。该现象被文章用来证明用户校验阶段已通过。

## 触发条件

- 使用文章所述 Jpom v2.11.12 实现。
- WebSocket 路由可到达 `ServerWebSocketInterceptor`。
- 握手查询参数 `userId` 可由客户端控制。
- `checkUser` 未做严格摘要格式校验，且后续处理器允许从握手鉴权继续处理。

文章明确提供的是本地授权靶场对比结果；没有证明所有 WebSocket 路由、部署模式或后续 handler 都能完成命令执行，因此本卡只记录握手认证绕过场景。

## 利用步骤

1. 在授权靶场确认 WebSocket 路径由 `ServerWebSocketInterceptor` 处理。
2. 审计握手代码，确认 `userId` 来源为 URL 查询参数，且未绑定签名或现有会话。
3. 使用安全、非破坏性的验证输入，观察握手响应是否越过用户校验并进入后续 handler 类型判断。
4. 将结果与真实用户名或无效输入的对照结果比较，确认差异来自用户校验语义而不是网络错误。

本文原文含具体握手 URL 和验证值；本卡不复制可直接攻击第三方的请求。

## PoC

无可直接运行 PoC（原文含授权靶场对比请求，但本卡仅保留机制和验证方法）。不得在非授权目标上建立 WebSocket 连接或尝试认证绕过。

## 变体与关联

- 与 `web-generic-auth-jpom-condition-expression-admin-session-bypass` 是同一根因在不同认证入口的两个场景；HTTP 头入口建立管理员会话，WebSocket 入口作用于握手鉴权，本卡不重复描述 HTTP 入口。
- 文章没有证明该握手入口本身独立完成操作系统命令执行；脚本执行属于后续功能链，需另有管理员能力和具体路由条件。
- 可关联 `web-generic-websocket` taxonomy 下的认证与消息处理卡，但现有候选为不同产品/不同技术链。

## 检测与防御

- 对所有 `/socket/*` 握手请求检查 `userId` 参数，不仅检查 HTTP 认证头和请求体。
- 不接受客户端直接指定用户标识；使用已验证会话或签名、短时效的握手票据绑定用户。
- 在共用的 `checkUser` 入口执行严格 40 位十六进制摘要校验，并将异常输入统一拒绝。
- 对握手阶段出现异常查询表达式、用户校验通过但后续 handler 失败的请求告警。
- 升级到文章所述修复版本 v2.11.13 或更高版本，并复核 WebSocket 入口是否使用修复后的认证函数。
