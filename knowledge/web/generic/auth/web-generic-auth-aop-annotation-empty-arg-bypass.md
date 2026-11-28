---
id: web-generic-auth-aop-annotation-empty-arg-bypass
title: Spring AOP @DePermissions 注解鉴权：受保护参数缺省为空时 access() 直接 return true，AND 逻辑被绕过
type: scenario
domain: web
path: web/generic/auth
technique: aop-annotation-empty-arg-authorization-bypass
aliases:
- AOP 注解鉴权绕过
- 空参数直接放行
- DePermissions 越权
- 环绕通知鉴权缺陷
- AND 逻辑权限绕过
tags:
- java
- spring
- aop
- authorization
- permission-bypass
- annotation
- parameter-binding
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V702
  verified_at: '2026-11-13T20:33:58+08:00'
  notes: 已对照原文与截图核对：@DePermissions(value, logical 默认 AND)、@DePermission(type/value/level 默认 COMMON_LEVEL_USE=1/paramIndex 默认 0)、切面 isAdmin 直通、AND 循环 access(args[paramIndex],...) 与 access() 开头 ObjectUtils.isEmpty(arg) return true 均与截图一致；update 接口 id(默认1)+pid(level=PANEL_LEVEL_MANAGE=5) AND 组合与原文一致。修正：PoC 路径由 /api/panelGroup/update 改为 /api/<module>/update（原文只显示 @PostMapping("/update")，未给出类级前缀）。未验证点：普通用户只传 id 更新成功的响应截图未随文落地，未在本机复跑；原文未标受影响版本；frontmatter 无 sources/source_url。
---

## 一句话结论

自定义 AOP 注解 `@DePermissions` 用环绕通知对方法上每个 `@DePermission` 逐项校验，而校验函数 `access()` 开头对空参数直接 `return true`；当接口用 `logical = AND` 同时要求两个资源权限时，普通用户只要省略其中一个受保护参数（如 `pid`），该项就被当作通过，从而绕过权限校验执行只有管理员能做的更新操作。

## 原理

- 鉴权模型：`@DePermissions` 持有 `DePermission[] value()` 与 `Logical logical()`（默认 AND）；每个 `@DePermission` 声明 `type`（资源类型）、`value`（受保护参数/字段名）、`level`（所需等级，默认 `COMMON_LEVEL_USE=1`）、`paramIndex`（方法参数下标，默认 0）。
- 切面 `DePermissionAnnotationHandler#PermissionsAround` 先判断 `AuthUtils.getUser().getIsAdmin()`，管理员直接 `point.proceed()`；非管理员则遍历注解数组，AND 逻辑下必须所有项都通过才放行：
  `access(args[permission.paramIndex()], permission, 0)`。
- `access()` 的判定顺序：
  1. `if (ObjectUtils.isEmpty(arg)) return true;` —— 传入的校验对象为空（未传/为 null/空串）时直接视为有权限；
  2. 按 `annotation.type()` 取当前用户在该资源类型下可访问、且 `level >= requireLevel` 的资源 ID 集合；
  3. 对 String/包装类型/集合/数组等做包含或递归判断。
  对 bean 参数，切面按注解 `value` 指定的字段取值再进入上述判断（因此 `value = "pid"` 对应请求体中的 pid 字段）。
- 缺陷：第 1 步把“未提供受保护对象”当成“无需校验/有权限”，而不是“拒绝”。在 AND 组合里，多个 `@DePermission` 变成“只要把高等级那一项的参数留空就自动满足”，只剩低等级项还在校验。
- 原文示例：`update` 接口同时要求 `id`（level 默认 1）与 `pid`（level `PANEL_LEVEL_MANAGE=5`）。普通用户 level=1 通过第一项；请求体只传 `id` 不传 `pid`，`pid` 对应校验对象为空 → `access()` 返回 true → AND 两个条件都“满足”，普通用户成功调用本应管理员才能用的更新接口。

## 触发条件

- 应用使用该自定义注解 + AOP 环绕通知做权限校验，且 `access()` 对空参数直接放行。
- 接口上存在多个 `@DePermission` 且 `logical = AND`，其中至少一项的资源等级高于攻击者。
- 高等级项对应的参数是可选/可省略的（请求体字段、查询参数、路径变量任一可缺省），后端在参数缺省时仍继续执行业务。
- 攻击者拥有低等级账号，能找到该接口路径与参数结构。

## 利用步骤

1. 审计切面代码，确认 `access()` 对 `ObjectUtils.isEmpty(arg)` 直接返回 true，且 AND 循环逻辑不会因某参数缺失而提前拒绝。
2. 找到目标接口的注解配置：哪些 `@DePermission` 要求高等级、各自绑定哪个参数/字段。
3. 用普通账号构造请求，正常传参调用，确认返回“无权限”。
4. 省略高等级项对应的参数（如去掉 `pid` 字段，或传空串/只传 id），再次调用；观察业务是否执行成功。
5. 用返回结果或数据变化确认越权效果（如普通用户修改了管理员创建的应用）。

## PoC

```http
# 正常调用（被拒绝）：同时传 id 与 pid；原文只显示 @PostMapping("/update")，前缀按目标实际路由
POST /api/<module>/update HTTP/1.1
Host: target
Content-Type: application/json
Authorization: <普通用户 token>

{"id":"<应用id>","pid":"<需要 PANEL_LEVEL_MANAGE 的父级id>","name":"x"}
```

```http
# 绕过：只传 id，不传 pid，使 pid 对应的 @DePermission 校验对象为空
POST /api/<module>/update HTTP/1.1
Host: target
Content-Type: application/json
Authorization: <普通用户 token>

{"id":"<应用id>","name":"hacked"}
```

```text
# 切面逻辑（示意）：
# for (DePermission p : annotations) {
#     boolean ok = access(args[p.paramIndex()], p, 0);
#     if (!ok) { access = false; break; }   // AND：全部通过才放行
# }
# access(arg, ...): if (ObjectUtils.isEmpty(arg)) return true;  // 空参数直接放行 → 绕过
```

## 变体与关联

- 变体：OR/任意逻辑组合下，空参数放行同样可让某项“自动满足”；若切面改为“空参数拒绝”，则不成立。
- 变体：同类缺陷常见于“参数为空则跳过校验”“资源 ID 为 null 时直接放行”的鉴权写法，可推广到拦截器/网关规则。
- 关联：[[web-generic-auth-missing-function-level-role-check]]（接口完全缺鉴权）、[[web-generic-auth-idor-current-path-replacement-sibling-crud]]（IDOR 类越权）、[[web-generic-auth-coalesce-null-default-privilege-escalation]]（NULL 被当作高权限的另一类默认值缺陷）。
- 边界：`access()` 对空参数拒绝、切面在参数缺失时抛异常、或业务层自行校验操作者权限时失效。

## 检测与防御

- 检测：审计 AOP 鉴权切面中 `isEmpty`/`null` 分支的返回值；关注 AND/OR 多注解接口的可选参数；灰度对比“传参与不传参”的响应差异。
- 防御：鉴权失败默认拒绝，空参数应视为不满足而非放行；对必填参数做服务端校验；高等级权限校验不应依赖客户端是否提供参数；对注解鉴权做单元测试覆盖参数缺省场景。
