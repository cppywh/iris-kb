---
id: web-generic-auth-thinkphp-trait-controller-noauth-crud-ajax-param
title: ThinkPHP5 公共 trait 控制器 CRUD 无鉴权 + var_ajax 参数伪装 isAjax：未授权任意表增删改查并写 XSS
type: scenario
domain: web
path: web/generic/auth
technique: thinkphp-trait-controller-missing-authz-ajax-flag
aliases:
- Controller.php 任意增删改查
- ThinkPHP trait 控制器未授权
- _ajax 绕过 isAjax
- var_ajax 伪装
- model($controller) 任意表操作
tags:
- php
- thinkphp
- auth-bypass
- missing-authz
- crud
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
  verified_at: '2026-11-15T09:35:16+08:00'
  notes: 已对照原文与全部38张截图核对；已按截图修正正文细节；未实际执行PoC，结果以原文截图为准
---

## 一句话结论

后台公共 trait 控制器提供的 `index`/`edit`/`add`/`delete` 方法没有任何登录校验，且 `$controller = $this->request->controller(); $m = model($controller)` 把控制器名直接映射为同名数据表；`edit` 等写操作只靠 `isAjax()` 分支判断，而 `isAjax()` 只要请求里带上配置的伪装变量（默认 `_ajax`）且值为真就返回 true。于是未授权攻击者可对任意未鉴权控制器的同名表做全表读取、按 id 改任意列、插入与删除记录，并可顺带写入存储型 XSS。

## 原理

- **控制器名即表名**：ThinkPHP 默认模型名与表名一致，`model($controller)` 按当前请求的控制器名取模型，后续 `where/order/paginate/insert/update/delete` 都作用在同名表上。哪个控制器有缺陷，就能操作哪张表。
- **index 全表读取**：`$param = input('get.')` 交给 `search()`，`search()` 只把值非空且键在表字段列表中的参数并入 `where['map']`；GET 不带参数时 `$param` 为空，`where['map']` 也为空，查询返回全表分页数据并渲染到页面。
- **edit 两条分支**：
  - `if ($this->request->isAjax())`：`$data = input('post.')`，仅覆写 `update_time`、按需处理缩略图与 md5 密码，然后 `$m->allowField(true)->save($data, ['id' => $data['id']])`。`allowField(true)` 只校验请求列名在表中存在，不校验列值，也不校验当前用户是否有权改这条记录。
  - 非 Ajax：`$id = input('id')`，`$m->where('id', $id)->find()` 回显该记录。
- **isAjax 可伪造**：`isAjax()` 先比较 `X-Requested-With`，再执行 `return $this->param(Config::get('var_ajax')) ? true : $result;`——只要请求参数中存在配置名（默认 `_ajax`）且其值为真（如 `_ajax=1`）就为 true。因此普通表单请求加 `_ajax=1` 即可进入写入分支。
- **add/delete 同构**：与 edit 几乎相同，insert 任意列、按 id 删除，均无权限判断。
- **未授权来源**：trait 方法本身不含 Auth；控制器是否可调取决于各自的 `_initialize`。原文中 Admin 控制器的 `_initialize` 只取 Session 不判空，Page/Product/Service/Xcxaccount 等控制器更直接把父类 `_initialize` 重写为空方法，覆盖了 Base 控制器的登录跳转，于是这些方法全部暴露。
- **XSS 变体**：任意表的 add/edit 都能写任意列文本；向 Product/Xcxaccount 等后台列表展示的表写入 `<script>alert(666)</script>`，管理员打开对应列表即触发存储型 XSS。

## 触发条件

- 目标为 ThinkPHP5 应用，控制器通过 trait 引入公共 CRUD 方法。
- 控制器未继承有效鉴权基类，或重写 `_initialize()` 为空/不判空，使公共方法未授权可达。
- 请求控制器名与数据库表名一致（ThinkPHP 默认行为），且表中有 id 列。
- 请求可带配置的 ajax 伪装参数（默认 `_ajax`）。

## 利用步骤

1. 枚举后台控制器（Admin、Page、Product、Service、Xcxaccount 等），逐个确认未登录访问其方法不跳转登录页。
2. 读取：`GET /admin/<controller>/index`，不带参数或带字段名做过滤，返回该表全部数据。
3. 修改：`POST /admin/<controller>/edit`，body 带 `_ajax=1` 与目标 `id`、要改的列（仅需列名存在于表中）。
4. 新增：`POST /admin/<controller>/add`，body 带 `_ajax=1` 与各列值。
5. 删除：`POST /admin/<controller>/delete`，body 带 `id`。
6. XSS：对 Product/Xcxaccount 等表 add 含 `<script>` 的标题/名称字段，等管理员浏览对应后台列表触发。

## PoC

```http
POST /admin/admin/edit HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

_ajax=1&id=1&username=admin&password=123456
```

```http
POST /admin/product/add HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

_ajax=1&title=<script>alert(666)</script>
```

响应分别为 `{"status":1,"msg":"修改成功","info":""}` 与 `{"status":1,"msg":"添加成功","info":""}`；删除 `id=2` 返回 `{"status":1,"msg":"删除成功","info":""}`。

## 变体与关联

- 入口变体：子控制器 `public function _initialize() {}` 覆盖父类鉴权（Page/Product/Service/Xcxaccount），是该链放大的关键；见本卡原理部分，原文用 Product、Xcxaccount 两个控制器演示 XSS。
- 关联：Admin 控制器 `_initialize` 只取 Session 不判空，导致 `admin_update` 未授权改密：`web-generic-auth-thinkphp-admin-initialize-session-null-unauth-password-update`。
- 关联：前台留言接口整包 insert 写入存储型 XSS（不同 sink）：`web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook`。
- 关联：信呼 OA `publicsaveAjax` 同样允许任意表/字段写入，但机制是签名表名 + record 写入，与本卡 `model($controller)` + `allowField(true)` 不同：`web-generic-auth-xinhu-publicsave-arbitrary-table-write`。

## 检测与防御

- 审计：检查 trait/基类公共方法的 `_initialize` 调用链与登录判断；搜索 `model($this->request->controller())`、`allowField(true)->save(input(...))` 这类模式。
- 架构：公共 CRUD 方法必须内置服务端权限校验（按表/记录/角色），不能依赖各控制器自觉；控制器名到模型的映射加白名单。
- 细节：`isAjax()` 只能用于响应格式判断，绝不能作为鉴权或业务分支的信任依据；`allowField` 使用显式字段白名单而非 `true`。
- 检测：未登录请求访问 `/admin/*/edit|add|delete` 且带 `_ajax` 参数的日志；后台表数据出现由非管理会话写入的 `<script` 内容。
