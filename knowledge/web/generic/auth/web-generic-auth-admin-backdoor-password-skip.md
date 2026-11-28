---
id: web-generic-auth-admin-backdoor-password-skip
title: admin 万能密码 Skip：抓包看到 pass=skip 参数暴露后门凭据，用户 admin + 密码 Skip 直接登录后台且同产品多实例通用
type: scenario
domain: web
path: web/generic/auth
technique: admin-backdoor-password-skip-login-bypass
aliases:
- Skip 万能密码
- admin 后门口令
- pass=skip 登录绕过
- 硬编码后门密码 Skip
- 管理员固定口令登录
tags:
- web
- auth
- backdoor
- hardcoded-password
- login-bypass
- admin
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V857
  verified_at: '2026-11-16T11:17:58+08:00'
  notes: 已对照原文核对：pass=skip 线索、admin/Skip 登录绕过与同产品多实例通用均与原文/图08一致；未验证点：原文未具名产品且截图中密码打码，Skip 字面值为原文单源陈述，卡内已标 medium confidence
---

## 一句话结论

某 ASP.NET 后台产品在请求中出现 `pass=skip` 一类参数，说明其内部以固定口令验证 admin 账号；直接以用户名 `admin`、密码 `Skip` 登录即可绕过正常口令校验进入后台，且同一产品的多个部署实例通用。

## 原理

- 在正常业务抓包中观察到请求带有 `pass=skip` 参数，而该请求对应的操作以 admin 用户身份执行，说明产品内部对 admin 账号使用固定字符串 `Skip` 作为口令（后门/内置账号）。
- 登录接口对 admin 用户的口令校验采用了该固定值：只要用户名是 admin、密码提交 `Skip`，服务端就判定成功，不需要知道真实管理员的密码。
- 由于是产品代码内置逻辑而非某一实例的数据，同一产品的不同站点/实例都会接受该口令，形成跨实例的通用管理后台入口。
- 这类后门通常源于开发调试遗留、集成用的固定账号，未在交付前移除；管理员改密只影响其真实口令，后门口令仍有效。

## 触发条件

- 目标部署了存在该内置 admin 固定口令的产品（文章未具名产品，ASP.NET/IIS 风格后台）。
- 登录接口直接可达，且未对 admin 账号加验证码强校验、IP 白名单、二次验证等额外限制。
- 产品未通过定制/升级移除后门口令。

## 利用步骤

1. 在侦察/抓包中留意请求参数里出现 `pass=skip`、`admin` 等硬编码标识，判断产品内部使用的是固定 admin 凭据。
2. 打开产品登录页，用户名填 `admin`，密码填 `Skip`，提交登录。
3. 成功进入后台后，验证同一产品的其他实例是否同样可登录（文章确认多实例通用）。
4. 后台内继续寻找上传、SQL 注入等功能点（文章后续即通过头像上传与 SQL 注入获取 shell）。

## PoC

```http
POST /login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

UserName=admin&Password=Skip&Code=<验证码>
```

（参数名以目标表单为准；核心是用户名 admin、密码字面值 Skip。）

## 变体与关联

- 变体：其他固定后门口令/账号（产品内置 `admin/admin`、`test/test`、特定保留字符串）思路相同；可在 JS、配置、请求参数、错误信息中寻找硬编码凭据线索。
- 关联：弱口令与默认口令是多实例部署的通用攻击面；拿到后台后再接文件上传、SQL 注入等链。
- 边界：产品已移除后门、admin 账号被禁用或登录加了二次校验时不成立；文章未给出产品名称，命中需要结合目标指纹判断。

## 检测与防御

- 检测：登录日志中出现 username=admin、password 为固定后门口令的成功记录；同一 admin 账号从多个来源 IP 登录；产品请求参数中出现 pass=skip 类内部参数。
- 防御：移除代码中的内置/调试账号与固定口令；管理员账号改密并启用强口令与 MFA；对 admin 登录做来源限制与异常告警。
- 加固：上线前对产品做硬编码凭据审计（源码、配置、前端 JS、二进制字符串）。
