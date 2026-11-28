---
id: web-generic-auth-bola-mechanic-report-sequential-id
title: 机修报告链接自增 report_id 水平越权：替换 ID 读取他人维修报告、邮箱与电话
type: scenario
domain: web
path: web/generic/auth
technique: bola-mechanic-report-sequential-id-read
aliases:
- crAPI 机修报告越权
- report_id 遍历
- 维修报告 IDOR
- 自增 ID 水平越权
- 报告详情无归属校验
tags:
- web
- auth
- bola
- idor
- api
- sequential-id
- pii
- crapi
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:36:11+08:00'
  notes: 已对照原文全文与截图核对：contact_mechanic 响应 report_link?report_id=6，改 report_id=5 读取他人报告（user/vehicle/owner 邮箱电话 VIN），与图07-08吻合；无版本信息；未实测。
---

## 一句话结论

提交“联系机修工”后，服务端返回的报告链接使用自增数字 `report_id`；报告详情接口只按 `report_id` 查询、不校验请求者是否为报告所有者，把 ID 改成相邻整数即可读取他人的维修报告，包含车辆 VIN、车主姓名/邮箱/电话和故障描述。

## 原理

- **BOLA 根因**：报告详情接口把 URL 查询参数里的 `report_id` 直接作为数据库主键查询，鉴权只要求携带有效登录 token，没有比较报告所属用户与当前会话用户。
- **为什么容易发现**：创建报告的动作本身会回显对象标识。`POST /workshop/api/merchant/contact_mechanic` 的响应中，`response_from_mechanic_api.report_link` 形如 `.../mechanic_report?report_id=6`，直接暴露了对象类型（报告）、查询方式（GET + 数字参数）和 ID 空间（连续整数）。把自己的 `report_id` 减一或加一，就能验证是否存在他人报告。
- **数据为什么敏感**：报告详情把关联的 `user`、`vehicle`、`owner` 对象一起返回，包括报告人邮箱、车辆 VIN、车主邮箱和手机号、问题描述；这些信息可用于诈骗、社工、精准钓鱼，或作为其他接口（找回密码等）的输入。
- **可枚举性**：`report_id` 为全站自增序列，与用户无关；任意账号只要顺序遍历即可批量拉取全站维修报告。

## 触发条件

- 业务中存在“创建后返回详情链接”的功能（工单、报告、订单、分享页等），链接或响应泄露对象 ID。
- 详情接口用客户端传入的 ID 直接查库，只校验登录态，不做对象级归属校验。
- 对象 ID 为自增数字或其它可预测形式，且详情响应包含他人 PII 或车辆等敏感数据。
- 攻击者持有任意低权限账号即可触发创建动作并拿到合法链接格式。

## 利用步骤

1. 用普通账号发起“联系机修工/提交报告”请求，抓包记录 POST 请求与响应。
2. 从响应中取回显的报告链接，确认详情接口路径与参数名（原文为 `GET /workshop/api/mechanic/mechanic_report?report_id=<N>`）。
3. 保持自己的登录 token 不变，把 `report_id` 分别改成 `N-1`、`N+1`、`N-2` 等相邻值重放。
4. 若返回 200 且响应中出现非本人的 `user.email`、`vehicle.vin`、`owner.email/number` 等字段，即确认越权；用两个账号交叉验证归属。
5. 顺序遍历 ID 区间（可配合 Burp Intruder 的 Numbers payload）批量导出报告；注意控制请求频率，避免触发限流或产生大量业务噪音。

## PoC

```http
POST /workshop/api/merchant/contact_mechanic HTTP/1.1
Host: target
Authorization: Bearer <自己的 token>
Content-Type: application/json

{"mechanic_code":"TRAC_JHN","problem_details":"test","vin":"<自己的 VIN>","mechanic_api":"http://target/workshop/api/mechanic/receive_report","repeat_request_if_failed":false,"number_of_repeats":1}

# 响应中报告链接暴露自增 ID：
# "report_link":"http://target/workshop/api/mechanic/mechanic_report?report_id=6"

GET /workshop/api/mechanic/mechanic_report?report_id=5 HTTP/1.1
Host: target
Authorization: Bearer <自己的 token>

# HTTP/1.1 200 OK —— 返回他人报告
{"id":5,"mechanic":{"id":1,"mechanic_code":"TRAC_JHN"},
 "user":{"email":"<报告人邮箱>","number":""},
 "vehicle":{"id":25,"vin":"<车辆 VIN>"},
 "owner":{"email":"<车主邮箱>","number":"<车主电话>"},
 "problem_details":"<故障描述>","status":"Pending"}
```

说明：路径、参数与响应字段取自 crAPI 靶场实测截图；`mechanic_code`、`vin` 等按目标系统的合法值替换。

## 变体与关联

- 同靶场同接口不同漏洞：`contact_mechanic` 的 `mechanic_api` 字段还可造成全响应 SSRF，见 [[web-generic-ssrf-merchant-contact-mechanic-url-fetch]]；本卡是同一业务创建动作返回的报告 ID 被用于 BOLA。
- 同类“详情接口按自增 ID 直查、无归属校验”的通用模式可参考 [[web-generic-auth-education-note-comment-delete-idor-global-id]]、[[web-generic-auth-school-award-id-param-idor-crud]]、[[web-generic-auth-patient-infocode-idor-pii-enumeration]]。
- 自增 ID 结合“创建接口回显链接”的发现思路，也可用于订单、工单、发票、分享页等对象。

## 检测与防御

- 查询报告前绑定会话用户：`WHERE id=? AND user_id=?` 或由访问控制层校验报告 owner；管理员查询需单独授权。
- 报告详情使用最小 DTO，不返回内部 `user`/`owner` 原始对象；邮箱、电话按需脱敏。
- 对 `report_id` 这类顺序标识使用不可预测 ID（UUID/随机串）只能增加遍历成本，仍需对象级授权。
- 监控同一账号访问大量不同 `report_id` 的行为（ID 分布跨度、200 比例、遍历节奏），并对报告访问记录审计日志。
