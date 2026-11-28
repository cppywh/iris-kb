---
id: web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook
title: ThinkPHP5 前台留言接口 input('put.') 整包入库不设列白名单：PUT 任意列写 guestbook，后台触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: thinkphp-input-put-mass-insert-stored-xss
aliases:
- 留言处存储型 XSS
- guestbook 存储 XSS
- input('put.') 整包入库
- ThinkPHP 批量赋值 XSS
- 前台留言后台弹窗
tags:
- php
- thinkphp
- xss
- stored-xss
- mass-assignment
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V809
  verified_at: '2026-11-15T09:35:14+08:00'
  notes: 已对照原文与全部38张截图核对；已按截图修正正文细节；未实际执行PoC，结果以原文截图为准
---

## 一句话结论

前台留言接口用 `$data = input('put.')` 把整个请求参数数组当数据行，仅覆盖 `create_time`/`update_time`/`listorder`/`status`/`content` 几个键，其余列名（如 username、acreage）完全由攻击者决定并原样传入 `Db::name('guestbook')->insert($data)`；未做 HTML 过滤、也未限制列名，未授权 PUT 写入带 `<script>` 的字段后，管理员在后台留言列表查看时触发存储型 XSS。

## 原理

- **Source 是整包参数**：`input('put.')`（带点号且无具体键名）返回整个 PUT 参数数组，数组的键即数据库列名、值即列值，等于把「列名 + 值」一起交给攻击者。
- **只覆盖固定列**：代码随后强制 `$data['create_time'] = time()`、`$data['update_time'] = time()`、`$data['listorder'] = 0`、`$data['status'] = 0`、`$data['content'] = ''`，只堵住了这几列；`id`、`username`、`telephone`、`acreage` 等列保持用户提交值（原文根据 guestbook 表结构确认 username/acreage 为 VARCHAR(255)，可放完整 payload）。
- **Sink 不做 HTML 处理**：`Db::name('guestbook')->insert($data)` 只做 SQL 层转义（值不能逃逸 SQL），不会把 `<`/`>` 编码；`<script>` 原样落库。
- **触发在后台**：后台「预约留言」列表把 username/acreage 等字段渲染进页面时未做 HTML 转义，管理员打开列表即在其会话中执行脚本；原文用 `<script>alert('xss')</script>` 在后台弹窗验证。
- **危害**：留言接口面向公网任意访客且未鉴权，攻击者可持续写入恶意留言，等待或诱导管理员查看留言列表，从而以管理员身份执行操作（创建管理员、调用后台接口、窃取数据等）。

## 触发条件

- 前台留言/预约接口可达且无需登录。
- 接口以 `input('put.')`/`input('post.')` 整包取参后直接 insert，未做字段白名单与内容过滤。
- 后台留言列表或详情页对相关字段未做 HTML 转义。
- 管理员会查看留言列表（等待或社工）。

## 利用步骤

1. 确认留言接口与请求方法（原文为 PUT `/api/index/guestbook`），可不带会话直接提交。
2. 在未被代码覆盖的列（username、acreage）中放入 XSS payload，其他必填列按表结构随便填。
3. 提交成功返回 `1`（或框架的插入结果），确认数据已入库。
4. 管理员打开后台预约留言列表，脚本在管理员浏览器执行（原文为弹窗）。

## PoC

```http
PUT /api/index/guestbook HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=张三&telephone=15812341234&acreage=<script>alert('xss')</script>
```

响应：`1`

实际利用可替换为窃取后台页面数据/令牌或代替管理员发起请求的脚本；原文仅演示弹窗。

## 变体与关联

- 变体：若 `content` 等被覆盖列也参与后台展示，可通过控制 `id`/插入顺序或使用其他未被覆盖的列绕过覆盖逻辑；列白名单缺失时任何表字段都可写入。
- 关联：后台各控制器未鉴权时，可用通用 trait 的 add 方法向其他表写入同类 XSS（Product/Xcxaccount 表），见 `web-generic-auth-thinkphp-trait-controller-noauth-crud-ajax-param`。
- 关联：JFinalCMS 前台留言 `getModel` 绑定入库、后台审核触发的存储型 XSS 思路相同，但 sink 是 getModel 自动绑定而非整包数组 insert：`web-generic-xss-jfinalcms-guestbook-getmodel-stored-admin-review`。

## 检测与防御

- 开发：`input('put.')` 整包取参必须经过列白名单（只允许预定义列）后再入库；写入前对文本字段做 HTML 转义或富文本白名单净化。
- 输出侧：后台列表/详情对数据库内容统一 HTML 编码，避免二次注入。
- 检测：留言表出现含 `<script`、`onerror`、`javascript:` 等特征的历史记录；未登录请求直接向留言接口写入非表单预期列名（如 acreage 或任意新列名）的日志。
