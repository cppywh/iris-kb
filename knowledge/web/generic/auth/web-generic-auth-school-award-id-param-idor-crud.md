---
id: web-generic-auth-school-award-id-param-idor-crud
title: 校园获奖申报平台以 id 参数直查记录：viewPage/edit/delete 均无归属校验，可越权读改删他人申报
type: scenario
domain: web
path: web/generic/auth
technique: school-award-id-param-idor-crud
aliases:
- 获奖申报平台越权
- studentaward viewPage 越权
- id 参数水平越权
- 越权修改申报
- 越权删除申报
- 校园服务平台 IDOR
tags:
- web
- idor
- broken-access-control
- horizontal-privilege
- spring
- award-platform
- crud
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V738
  verified_at: '2026-11-14T07:50:42+08:00'
  notes: 已对照原文与 20 张截图核对：viewPage?id=3021 越权读他人 createRealName/createUserName、edit?id=3119 越权改、delete?id=3119 越权删（返回删除成功）三接口均无归属校验；PoC 参数与截图一致。修正：原文截图 viewPage 首次捕获为 GET（后文 3122 为 POST，两者均可用），已将 PoC 改为 GET 并注明。roleIds 提权与既有卡 web-generic-auth-roleid-roleids-parameter-tampering-admin 同链，跳过合理。未复跑 PoC。
---

## 一句话结论

校内获奖申报平台的 `studentaward` 系列接口用客户端传入的 `id` 直接定位记录，服务端只校验登录、不校验记录归属：把编辑/查看请求里的 `id` 从自己的改成他人的，`/studentaward/viewPage` 会返回他人的申报详情（含申报人真实姓名与账号），`/studentaward/edit` 与 `/studentaward/delete` 可修改或删除他人的申报，构成完整的水平越权 CRUD。

## 原理

- 申报流程中每条记录有自增 `id`，前端点「编辑」时以 `id` 为参数请求详情/保存。服务端实现是典型的「按 id 查库后直接返回/更新/删除」，SQL 条件只有主键，没有 `and owner_id = current_user` 之类的归属约束。
- 认证与授权分离缺失：平台只要求登录（或任何有效会话），`viewPage/edit/delete` 均未做对象级授权（OWASP API #1 BOLA）。因此只要 id 可枚举（连续整数），任何登录用户都能遍历他人记录。
- 详情页把申报人信息一并渲染：`createRealName`（真实姓名）与隐藏字段 `createUserName`（创建人账号）随 HTML 返回，越权读同时泄露 PII；`edit` 保存时也只按 `id` 更新，`delete` 按 `id` 删除，三者共享同一缺陷。
- 该缺陷常出现在「快速开发」的 CRUD 脚手架中：列表接口做了分页/角色过滤，但详情、保存、删除接口直接复用主键参数，忘记补归属校验。

## 触发条件

- 目标平台存在获奖申报/类似业务对象，且 `viewPage`、`edit`、`delete` 等接口以客户端 `id` 定位记录。
- 攻击者拥有任意有效低权限账号（能进入申报页面）。
- 记录 id 可枚举（连续数字或时间戳形式），且服务端未对越权访问做二次校验。
- 响应中带有足够字段（申报人姓名、账号、附件路径等）放大危害。

## 利用步骤

1. 用测试账号新建一条申报，打开编辑页抓包，记录 `GET/POST /studentaward/viewPage?id=<自己的id>`（原文两种方法均可用）与 `POST /studentaward/edit` 的请求结构。
2. 把 `viewPage` 的 `id` 改成相邻/其它数字，重放；响应 HTML 中出现他人的 `createRealName`、`createUserName` 与申报内容即确认越权读。
3. 把 `edit` 请求中的 `id` 改成目标记录 id，修改业务字段（如 `awardName`）后提交；返回 `{"success":true,"msg":"<id>","obj":null}` 且目标记录变化即确认越权改。
4. 把 `delete` 请求的 `id` 改成目标记录 id，重放；返回「删除成功」即确认越权删。
5. 用脚本按 id 区间批量枚举，收集申报人姓名/账号等 PII；注意控制频率，避免影响业务。
6. 若详情页还返回附件路径（`static/provefile/...`），可与任意文件上传/下载缺陷组合进一步利用。

## PoC

```http
# 1) 越权读：把 id 换成他人记录（截图原始请求为 GET，POST 同样可用）
GET /studentaward/viewPage?id=3021 HTTP/1.1
Host: target
X-Requested-With: XMLHttpRequest
Cookie: <低权限会话>

# 响应 HTML 片段：
# <input name="createRealName" ... value="李**">
# <input name="createUserName" type="hidden" value="11****">

# 2) 越权改：只改 id 与业务字段
POST /studentaward/edit?id=3119 HTTP/1.1
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...

------WebKitFormBoundary...
Content-Disposition: form-data; name="id"

3119
------WebKitFormBoundary...
Content-Disposition: form-data; name="awardName"

测试789
------WebKitFormBoundary...--

# 3) 越权删
POST /studentaward/delete?id=3119 HTTP/1.1
Content-Length: 0

# 响应：{"success":true,"msg":"删除成功!","obj":null}
```

## 变体与关联

- **同类对象级越权**：[[web-generic-auth-js-route-leak-idor-update-delete]]（前端 JS 泄露 list/update/delete 后按 id 越权）、[[web-generic-auth-icecms-delete-by-id-idor]]、[[web-generic-auth-education-note-comment-delete-idor-global-id]]；本卡的特点是以 `viewPage/edit/delete` 三接口同源、ID 直接对应业务对象。
- **批量枚举**：id 为连续整数或时间戳时可用 Burp Intruder/脚本遍历；注意仅收集必要证据，避免大规模拉取。
- **与上传/下载组合**：详情页返回附件绝对/相对路径时，可衔接 [[web-generic-file-upload-school-award-provefile-id-jsp-upload]] 与 [[web-generic-file-inclusion-school-award-downloadfile-filename-type-traversal]] 完成 RCE 或任意文件读取。
- **边界**：若服务端在 SQL 中附带 `owner/tenant` 条件、或接口改用不可枚举 UUID 且校验归属，则本场景失效；仅前端隐藏按钮不构成防护。

## 检测与防御

- **修复**：所有按 id 操作对象的接口统一加归属校验（`where id=? and owner_id=当前用户`），列表/详情/更新/删除共用同一授权函数；管理员跨用户操作走独立授权。
- **ID 设计**：使用不可枚举 UUID 降低遍历价值（不能替代授权校验）。
- **检测**：同一账号短时间内用不同 id 访问 `viewPage/edit/delete`；请求 id 与当前会话用户不匹配却返回 200；删除/更新他人记录的审计日志。
- **加固**：接口层引入对象级授权（Spring Security `@PreAuthorize` + 方法内校验 owner）、操作审计与告警；对申报类业务的管理端与用户端接口分离。
