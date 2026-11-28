---
id: web-generic-auth-thinkphp-admin-initialize-session-null-unauth-password-update
title: ThinkPHP5 后台控制器 _initialize 只取 Session 不判空：未授权 PUT id/username 直接重置管理员账号密码
type: scenario
domain: web
path: web/generic/auth
technique: thinkphp-controller-initialize-session-no-check-password-update
aliases:
- Admin.php 未授权改密
- _initialize 未鉴权
- admin_update 任意改密
- ThinkPHP 后台账号接管
- doUpdate 未授权
tags:
- php
- thinkphp
- auth-bypass
- missing-authz
- account-takeover
- mass-assignment
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V809
  verified_at: '2026-11-15T09:35:10+08:00'
  notes: 已对照原文与全部38张截图核对；已按截图修正正文细节；未实际执行PoC，结果以原文截图为准
---

## 一句话结论

后台控制器的 `_initialize()` 重写了父类初始化却只执行 `$this->adminUserId = Session::get('adminUserId')`，不判空也不跳转登录；而对应的 `doUpdate()` 完全信任请求参数（`input('put.id')`、`input('put.username')`、`input('put.password')`），未登录攻击者直接请求该后台方法即可修改任意管理员的用户名与密码，接管后台。

## 原理

- ThinkPHP5 的控制器在执行任何公开方法（包括构造函数）之前都会先调用 `_initialize()`。该应用的 Admin 控制器重写了它并调用了 `parent::_initialize()`，但父类实现是空的（原文跟进确认方法体为空），所以初始化只做了「从 Session 取 adminUserId 存到属性」这一件事，没有任何 `empty($userID) → redirect(登录页)` 的判断。
- 应用里真正做鉴权的是另一个 Base 控制器模板：`$userID = Session::get('adminUserId'); if (empty($userID)) { $this->redirect('admin/Pub/login'); }`。Admin 控制器没有继承/沿用这条链路，等于把鉴权完全旁路，所有 admin 方法都能在未登录状态下调用。
- `admin_update()` 只是 `$m = new M(); return $m->doUpdate();`，而 `doUpdate()` 的输入全部来自请求体：`$user_id = input('put.id')`、`$data['username'] = input('put.username')`、密码来自 `md5(input('put.password'))`。攻击者可控 id 决定改哪一条 admin 记录，不需要任何会话身份。
- 执行 `Db::name('admin')->where('id', $user_id)->update($data)` 后，目标管理员的 username/password/update_time 被写入；原文在未登录请求中即收到 `{"status":1,"msg":"修改成功!"}`（响应新建了 PHPSESSID，说明请求未携带既有会话），凭此可用新设的用户名/密码登录接管后台。
- 该方法里的用户名唯一性检查 `where("id != $user_id AND username = '".$data['username']."'")` 还存在字符串拼接注入（见同文 SQL 注入卡），未授权入口与注入叠加可直接拖库。

## 触发条件

- 目标为 ThinkPHP5 应用，后台控制器重写 `_initialize()` 但未保留登录校验（父类初始化为空或未调用鉴权基类）。
- 更新类方法从请求参数取目标 id 与账号字段，而不是取 Session 中的当前用户 id。
- 后台路由可直接访问（ThinkPHP 默认 `/模块/控制器/方法` 路由），无需前置会话。

## 利用步骤

1. 直接以未登录状态访问后台控制器方法路径，例如 `/admin/admin/admin_update`，确认不被重定向到登录页。
2. 提交目标管理员 id（常见为 1）、新的 username 与 password；代码会对 password 做一次 md5 后写库。
3. 观察返回：成功时 `{"status":1,"msg":"修改成功!"}`；若提示「账号已存在」说明 username 与他人冲突，换一个用户名再试。
4. 用修改后的用户名/密码登录后台，获得管理员权限。

## PoC

```http
POST /admin/admin/admin_update HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 35

id=1&username=admin&password=123456
```

响应：

```json
{"status":1,"msg":"修改成功!","info":""}
```

原文代码用 `input('put.id')` 读取 PUT 源；复现截图用的是 POST 表单体同样成功，说明该接口不限于 PUT 方法，直接发送 PUT 携带同样表单体亦可。

## 变体与关联

- 同一 `doUpdate()` 的 where 字符串拼接构成 SQL 注入双注入点：`web-generic-sqli-thinkphp-db-where-string-concat-put-id-username`。
- 同类根因：子控制器把 `_initialize()` 重写为空方法，覆盖父类鉴权，导致 trait 公共 CRUD 可未授权调用：`web-generic-auth-thinkphp-trait-controller-noauth-crud-ajax-param`。
- 变体：目标方法若用 Session 取 id 但未判空，仅能改「id=0/空」记录，可利用性下降；审计时需确认 id 来源于请求而非 Session。

## 检测与防御

- 审计：全局搜索后台控制器里的 `function _initialize`，确认是否调用带登录判断的父类/基类实现；再检查所有 update/delete 方法的目标 id 是否来自 `input()`。
- 修复：`_initialize()` 中保留 `empty(Session::get('adminUserId'))` 则跳转登录；修改当前账号只允许使用 Session 中的 id，忽略请求 id；username 唯一性校验改用参数绑定。
- 检测：未登录状态直接访问 `/admin/admin/admin_update` 返回 200 且 `status=1` 的访问日志；管理账号用户名/密码在非登录会话下被修改的审计记录。
