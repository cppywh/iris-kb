---
id: web-java-component-jira-user-picker-unauth-username-enumeration
title: Jira REST /rest/api/2/user/picker 未授权用户名枚举：命中返回用户对象、未命中 total 0
type: scenario
domain: web
path: web/java/component
technique: jira-rest-user-picker-username-enumeration
aliases:
- Jira 用户名枚举
- Jira user picker
- /rest/api/2/user/picker
- Jira 未授权用户枚举
- X-AUSERNAME anonymous
tags:
- jira
- atlassian
- java
- rest-api
- username-enumeration
- information-disclosure
- recon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V817
  verified_at: '2026-11-15T14:08:13+08:00'
  notes: '已对照原文与截图核对：GET /rest/api/2/user/picker?query=zhangsan 未带认证返回 X-AUSERNAME: anonymous、命中返回 users/total:1(img15)，不存在用户返回空数组 total:0(img16)；PoC 与响应 JSON 逐字段一致；危害边界（仅枚举+displayName，不含邮箱口令）表述准确。原文未声明受影响版本区间，未设 affected_versions。未批量自动化复跑；dedup 除自比对均 new，dup-scan 无涉及 pair'
---

## 一句话结论

Jira 的 REST 接口 `/rest/api/2/user/picker?query=<用户名>` 在未登录（响应头 `X-AUSERNAME: anonymous`）状态下即可调用：用户名命中时返回该用户的 `name`、`key`、`displayName` 与渲染后的 `html`，`total` 为命中数；不存在时返回空 `users` 数组与 `total: 0`。攻击者据此批量枚举有效 Jira 账号，作为口令喷洒/爆破的输入。

## 原理

- `user/picker` 是 Jira 为「选择用户」控件提供的 REST 接口，按 `query` 做用户名/显示名匹配并返回 JSON 用户对象列表。测试实例（Jira 8.1.0）中该接口未要求认证，匿名请求返回 `X-AUSERNAME: anonymous` 且带正常数据。
- 响应存在稳定差异：命中时 `users` 数组包含 `{"name":"zhangsan","key":"zhangsan","html":"<strong>zhangsan</strong> (<strong>zhangsan</strong>)","displayName":"zhangsan"}` 且 `total` 为 1；未命中时 `users: []`、`total: 0`、`header: "Showing 0 of 0 matching users"`。攻击者只需判断 `total` 或数组是否为空即可确认用户名是否存在。
- 返回的 `displayName`/`key` 还可用于推断账号命名规律（姓名拼音、工号等），提高后续猜解命中率。
- 危害边界：该接口只泄露账号是否存在与显示名，不返回邮箱或口令；单独不构成登录突破，但为口令喷洒、撞库、社工和后续钓鱼提供精确账号清单。若站点启用匿名访问或默认 REST 匿名可达，风险最大。

## 触发条件

- Jira Server/Data Center 对外暴露，且匿名用户可访问 REST API（测试实例默认如此）。
- 攻击者可访问 `/rest/api/2/user/picker`，并已知或可猜的目标用户名候选（常见姓名字典、工号、邮箱前缀）。
- 目标未对 REST 做匿名限制、IP 限速或验证码类防护。

## 利用步骤

1. 直接访问接口验证匿名可达：
   `GET /rest/api/2/user/picker?query=zhangsan`
   观察响应头 `X-AUSERNAME: anonymous` 与 JSON 内容。
2. 对候选用户名字典逐个请求，按 `total`/`users` 是否为空判定账号是否存在；无需登录态与 Cookie。
3. 记录命中的 `name`/`key`/`displayName`，整理为账号清单。
4. 将账号清单交给口令喷洒/爆破环节（注意锁定策略），或用于构造钓鱼与社工目标。

## PoC

```http
GET /rest/api/2/user/picker?query=zhangsan HTTP/1.1
Host: target:8080
Connection: close
```

命中响应（HTTP 200，节选）：

```json
{
  "users": [
    {
      "name": "zhangsan",
      "key": "zhangsan",
      "html": "<strong>zhangsan</strong> (<strong>zhangsan</strong>)",
      "displayName": "zhangsan"
    }
  ],
  "total": 1,
  "header": "Showing 1 of 1 matching users"
}
```

未命中响应（HTTP 200）：

```json
{"users": [], "total": 0, "header": "Showing 0 of 0 matching users"}
```

测试实例为 Jira 8.1.0，未做批量自动化复跑。

## 变体与关联

- 同类「响应差异枚举用户名」通用手法见 [[web-generic-auth-error-message-username-enumeration]]（登录错误文案差异）、[[web-generic-auth-username-enumeration-timing-lockout]]（时间/锁定侧信道）；本卡是 Jira 组件具体的未授权 REST 端点。
- 枚举结果可衔接 [[web-java-component-jira-db-cwd-membership-admin-credential-hijack]]（数据库口令替换登录任意用户）或对外口令喷洒。
- 变体：`query` 传空串/公共前缀可能一次返回多个匹配用户（是否支持部分匹配与返回上限需按版本实测）；其他 Jira REST 用户相关端点是否同样匿名可达需逐版本验证。
- 边界：Jira 新版或加固站点关闭匿名 REST 访问、对 `/rest/api/2/user/*` 做鉴权或限速时失效。

## 检测与防御

- 关闭匿名访问，或在反向代理层对 `/rest/api/2/user/picker` 强制登录并做速率限制。
- 监控同一来源对 user picker 的高频、字典序 `query` 请求与大量 `total: 0` 响应；对异常枚举源封禁。
- 统一账号命名不可预测性有限，重点靠强口令、MFA 与登录失败锁定来降低枚举后的爆破价值。
