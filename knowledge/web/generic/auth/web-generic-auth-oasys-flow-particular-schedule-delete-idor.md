---
id: web-generic-auth-oasys-flow-particular-schedule-delete-idor
title: oasys OA 对象级授权缺失：流程查看 particular 只判申请/审批人却不拦截他人 id 枚举，日程 dayremove 凭 rcid 直接删除
type: scenario
domain: web
path: web/generic/auth
technique: oasys-particular-dayremove-missing-object-authz
aliases:
- oasys 越权
- oasys IDOR
- particular 流程枚举
- dayremove 越权删除
- oa_system 越权
tags:
- java
- springboot
- idor
- access-control
- oasys
- oa
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V787
  verified_at: '2026-11-14T22:32:25+08:00'
  notes: 已对照原文与全部图核对：ProcessController.particular 取 id/proid/typename 后仅以 process.getUserId().getUserId().equals(userId) 决定 name=审核/申请，无拒绝分支（图20/21）；低权限 venom 流程列表 0 条（图22）；Burp Intruder 枚举 id 0-12，10xxx 有内容/92 不存在（图24）；DaymanageController.dayremove 仅 daydao.findOne(rcid)+delete，无归属校验（图56/57）；DayManageDao→JpaRepository→QueryByExampleExecutor.findOne(Optional) 链路（图58/59/60/61）。未验证点：日程删除成功仅有原文文字断言、未见图；未本机复跑；无版本号未设 affected_versions。dedup related（同项目 deptmanage 为垂直越权、不同链）非同链，dup-scan 无 pair。
---

## 一句话结论

oasys OA 两个前台接口缺少对象级权限校验：`/particular?id=<proid>` 取流程后只用 `process.getUserId().getUserId().equals(userId)` 判断当前用户是「申请人还是审核人」来切换页面标题，并不拒绝非相关用户访问，任意低权限职工可枚举 id 读取全公司流程（报销、审批等）；`/dayremove?rcid=<id>` 仅 `daydao.findOne(rcid)` 后直接 `delete`，任意用户可删除他人日程。原文用低权限账号 venom 枚举出大量流程、删除日程均成功。

## 原理

- **particular 的逻辑缺陷**：`ProcessController.particular(@SessionAttribute("userId") Long userId, ...)` 中 `String id = req.getParameter("id")`，`prodao.findOne(proid)` 取流程后：
  `Boolean flag = process.getUserId().getUserId().equals(userId);`
  `if(!flag){ name="审核"; } else { name="申请"; }`
  ——`flag` 只用于显示名字，代码在任何分支都继续用 `proservice.index3(name, user, typename, process)` 渲染并返回流程详情，没有 `if(!flag && 当前用户不是审批人) return 403`。因此任意登录用户只要改 `id` 就能看任意流程。
- **dayremove 的逻辑缺陷**：`DaymanageController.dayremove(@RequestParam("rcid") Long rcid){ ScheduleList rc = daydao.findOne(rcid); daydao.delete(rc); return "/daymanage"; }`——查询与删除之间没有校验 `rc` 的所属用户是否为当前会话用户（`@SessionAttribute userId` 甚至未被使用），`findOne`（Spring Data `QueryByExampleExecutor`，返回 Optional）只验证 id 存在。
- **为什么叫对象级授权缺失（IDOR）**：功能级鉴权（是否登录）存在，但对象级鉴权（这个对象是否属于我/是否授权给我）缺失；id 为自增数字，可枚举。
- **危害**：读取全公司审批流/报销内容（含金额、人员、意见）→ 信息泄露与业务情报；删除任意日程 → 业务破坏、干扰审批节奏；两者可组合做社工与流程伪造准备。

## 触发条件

- 任意登录职工账号（低权限即可，原文 venom）。
- 目标接口按 id 直接取对象且无归属校验（原文版本）。
- 流程/日程 id 为可枚举数字。

## 利用步骤

1. 用低权限账号登录，访问「流程管理 → 我的申请」，确认列表为空（原文 venom 共 0 条）。
2. 抓取任意流程查看请求 `/particular?id=1&typename=费用报销`，保持会话用 Burp Intruder 枚举 `id` 0..N，观察响应长度（原文 10xxx 均为有内容，92 为不存在）→ 越权读取他人流程。
3. 访问日程管理，抓取 `/dayremove?rcid=<id>`，改为他人日程 id 提交，返回 `/daymanage` 即删除成功（无权限提示）。
4. 批量导出流程内容（申请人、金额、审批意见）用于情报；持续枚举删除日程制造业务异常。

## PoC

```text
# 越权读取任意流程（低权限会话）
GET /particular?id=1&typename=%E8%B4%B9%E7%94%A8%E6%8A%A5%E9%94%80 HTTP/1.1
Cookie: JSESSIONID=<低权限会话>

# 越权删除任意日程
GET /dayremove?rcid=<他人日程id> HTTP/1.1
Cookie: JSESSIONID=<低权限会话>
```

## 变体与关联

- 变体：`particular` 的 `typename` 由请求传入，可切换不同类型尝试越权读取其他业务（报销、请假等）。
- 关联：[[web-generic-auth-form-field-id-idor-pii-enumeration]]、[[web-generic-auth-education-note-comment-delete-idor-global-id]]、[[web-generic-auth-icecms-delete-by-id-idor]]（ID 枚举/删除类 IDOR 通法）。
- 边界：需登录；若管理员在流程中配置了额外可见性控制可能缩小泄露面，但默认实现无此校验。

## 检测与防御

- 每个按 id 取对象的接口增加归属校验：流程须满足「申请人=我 或 审批人=我 或 管理员」，日程须满足「owner=我」；不满足返回 403 而非继续渲染。
- 使用不可枚举 id（UUID）降低枚举收益；列表接口按当前用户过滤。
- 统一在 service 层做对象级授权（如 Spring Security 的 `@PreAuthorize` + 资源归属表达式），避免每个控制器各自实现。
- 审计要点：搜 `findOne(参数)` 后直接 `delete/渲染` 且未引用 `@SessionAttribute userId` 的代码。
