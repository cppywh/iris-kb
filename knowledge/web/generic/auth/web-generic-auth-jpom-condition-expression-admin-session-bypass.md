---
id: web-generic-auth-jpom-condition-expression-admin-session-bypass
title: Jpom JPOM-USER-TOKEN 条件表达式解析导致未授权管理员会话绕过
type: scenario
domain: web
path: web/generic/auth
technique: authentication-header-condition-expression-injection
aliases:
- Jpom 认证绕过
- JPOM-USER-TOKEN 认证绕过
- Hutool Condition 认证绕过
- queryByBean 条件表达式认证
- CVE-2026-120201
tags:
- java
- jpom
- auth-bypass
- authentication
- session
- hutool
- orm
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
  verified_at: '2026-11-28T04:32:52-08:00'
  notes: 复核全文和可读截图；调用链、管理员会话结果、摘要白名单修复互相印证；未运行PoC。截图中部分细字无法独立逐字辨认，依原文转录。
  unverified:
  - 原始截图部分细小代码/响应无法逐字确认；版本范围除原文明确的v2.11.12与修复v2.11.13外未作扩展。
---

## 一句话结论

Jpom v2.11.12 的兼容认证头未校验输入格式，外部字符串进入 `UserService.checkUser` 后被 Hutool 条件查询解析为表达式，可在未提供有效凭据时命中用户记录并建立管理员会话。

## 原理

兼容认证入口从 `JPOM-USER-TOKEN` 读取字符串并直接调用 `checkUser`。`checkUser` 将该字符串写入用户模型的密码字段，再交给 `queryByBean`；底层 Hutool `Condition` 会把特定字符串解释为查询运算，而不是普通密码摘要。文章描述的靶场中，条件查询返回管理员记录，随后拦截器把用户对象写入会话，后续请求因会话而获得管理员身份。

文章明确将原因归纳为“外部输入 → Bean 字段 → queryByBean → 条件表达式解析”的语义错位。文章还说明：JWT 入口在签名校验后才进入同一函数，因此主链路是未校验的兼容认证头，而不是 JWT 签名通道。

## 触发条件

- 使用 Jpom v2.11.12 或文章所述存在同一实现的版本。
- 目标启用并可到达 `JPOM-USER-TOKEN` 兼容认证入口。
- 数据库中存在可返回的用户记录；文章靶场中为系统管理员。
- 入口未在到达 `queryByBean` 前校验密码摘要的长度和字符集。

文章明确给出 OpenJDK 1.8.0_512、Spring Boot 2.7.18、Hutool 5.8.34、H2 的靶场环境；这些是复现环境，不扩展为未明确声明的受影响范围。

## 利用步骤

1. 确认目标为 Jpom，并先观察无凭据请求返回的未登录业务结果。
2. 审计或在授权靶场中验证兼容认证头是否将外部值传入 `checkUser`，且未执行摘要格式校验。
3. 使用仅限授权环境的安全验证输入，观察认证结果是否从未登录状态变为已建立的管理员会话。
4. 检查会话中的用户对象、权限字段和后续受保护接口访问结果。

本文提供的具体请求值属于原文 PoC；本卡不复制可直接攻击第三方的请求内容。

## PoC

无可直接运行 PoC（原文含请求示例，但本卡仅保留机制与验证边界）。授权验证应使用隔离靶场和只读接口，不执行文章中的命令或附件。

## 变体与关联

- 文章还描述了同一 `checkUser` 汇聚点的 WebSocket 握手参数入口：参数未经签名或会话绑定即进入相同查询逻辑。它是同一根因的第二入口，不拆成独立漏洞卡。
- 文章列出多个条件表达式变体；本卡不逐一复述可利用字符串，防止把知识卡变成现成攻击清单。
- 可关联已有卡片 `web-generic-auth-token-renewal-trusted-user-headers-admin-jwt-forgery`，但其是客户端身份头被信任并代签 JWT，技术机制不同。
- 成功认证绕过后，Jpom 的脚本、构建、SSH、Docker 等高权限功能会放大影响；服务端脚本触发器的免登录调用是后续独立场景，但与本卡共享前置的管理员会话。

## 检测与防御

- 在网关/WAF 和应用层检查 `JPOM-USER-TOKEN` 是否符合严格的 40 位十六进制摘要格式；不使用兼容通道时直接丢弃该请求头。
- 在 `checkUser` 入口先做长度和十六进制字符集白名单校验；校验失败统一按认证失败处理，不返回查询错误。
- 不把外部凭据字符串作为 `queryByBean` 条件；认证应取出存储摘要后做常量时间比较。
- 升级到文章所述修复版本 v2.11.13 或更高版本，并核对实现确有摘要格式校验。
- 监测同一来源短时间内的未登录失败到管理员成功跳变、异常认证头和新建管理员会话。
