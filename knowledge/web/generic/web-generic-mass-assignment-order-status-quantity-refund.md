---
id: web-generic-mass-assignment-order-status-quantity-refund
title: 订单更新接口批量分配 status/quantity：改状态免费拿货、改数量放大退款金额
type: scenario
domain: web
path: web/generic
technique: mass-assignment-order-status-quantity-refund
aliases:
- 订单批量分配
- mass assignment 订单
- status 字段注入
- quantity 篡改退款
- 改状态免费拿货
- 订单状态机客户端可控
tags:
- web
- api
- mass-assignment
- parameter-binding
- order
- refund
- business-logic
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:08:52+08:00'
  notes: 已对照原文与全部25张截图（含放大图01-05/20）核对：PUT /workshop/api/shop/orders/3 提交 status=returned 返回200（图01）、PUT orders/9 提交 quantity=90 返回200且响应quantity=90（图04）、videos/35 conversion_params=1111 回写成功（图05）均与卡一致；400错误枚举合法状态图02亦一致。未验证点：'保留商品并退款'与'退款按90件计价'为靶场题设/推断，原文只展示状态与数量字段可被客户端改写并称可增加余额；未实际复现。原文无组件受影响版本，affected_versions 留空正确。
---

## 一句话结论

订单更新接口把请求体 JSON 直接绑定到订单模型、没有字段白名单时，客户端可在更新请求里附带 `status` 与 `quantity`：把已支付订单状态改成 `returned` 可在保留商品的同时拿到退款，把 `quantity` 从 1 改成 90 则退款按 90 件计价，余额被成倍放大。

## 原理

- **批量分配**：后端用自动绑定（如 Spring `@RequestBody`、结构体解码）把客户端 JSON 整体绑定到订单实体并落库，只校验了业务表单字段，没有限制 `status`、`quantity` 这类本应由服务端维护的属性；客户端多带的键被原样写入模型。
- **状态机被客户端掌控**：订单状态本应只随支付、发货、退货等后端事件迁移。错误响应会枚举出合法状态（`delivered`、`return pending`、`returned`），攻击者直接把已支付订单 PUT 成退款终态 `returned`，退款逻辑按该状态执行，商品却已发出/保留，达成“免费获得商品”。
- **数量参与退款计算**：退款金额通常按订单 `quantity × price` 计算。`quantity` 可被客户端改写且服务端未与支付流水核对，把 1 件改成 90 件后再触发退款，回款金额随之放大。
- **同类问题不止订单**：同一应用的用户视频更新接口也接受 `conversion_params` 等内部字段，说明“更新接口整体绑定请求体”的缺陷在多个资源上重复出现，危害从资金滥用延伸到内部状态被篡改。

## 触发条件

- 订单/资源更新接口用自动绑定接收 JSON，未使用 DTO 字段白名单或显式赋值，允许客户端写 `status`、`quantity` 等敏感字段。
- 订单状态与退款逻辑只看订单表字段，不与支付流水、物流记录交叉校验。
- 退款金额按订单数量与单价计算，且数量在退款前可被修改。
- 攻击者拥有普通账号并拥有至少一笔订单，接口按订单 ID 更新且不强制所有权校验或可用自己的订单。

## 利用步骤

1. 正常下单，抓取订单详情/更新请求，确认 `PUT /workshop/api/shop/orders/{id}` 接受 JSON 且返回订单对象。
2. 先提交非法状态值，从 400 错误的提示中枚举出合法状态集合（如 `delivered`、`return pending`、`returned`）。
3. 在请求体中附带 `status: "returned"`（或 `return pending`）提交，响应 200 且订单状态被改写，触发退款而商品保留。
4. 余额放大：把同一订单的 `quantity` 改为 90（原文值），提交后响应中 `quantity` 变为 90；随后按退款流程结算，退款金额按 90 件计算。
5. 访问用户 dashboard 查看 `available_credit`，确认余额增加；把字段换成其他订单/资源属性可继续测试其他批量分配点。

## PoC

改状态免费拿货：

```http
PUT /workshop/api/shop/orders/3 HTTP/1.1
Host: target
Authorization: Bearer <token>
Content-Type: application/json

{"product_id":1,"quantity":3,"status":"returned"}
```

响应 200，订单对象中 `"status":"returned"`，退款按退货处理。

改数量放大退款：

```http
PUT /workshop/api/shop/orders/9 HTTP/1.1
Host: target
Authorization: Bearer <token>
Content-Type: application/json

{"product_id":2,"quantity":90}
```

响应 200，订单对象中 `"quantity":90`、`"price":"10.00"`，退款按 90 件金额结算。

## 变体与关联

- 同一应用的视频接口 `PUT /identity/api/v2/user/videos/{id}` 接受 `{"conversion_params":"1111"}` 这类内部字段并写回视频对象，是同一批量分配缺陷在非资金场景的实例（内部转换参数被任意改写）。
- 与 Spring `@RequestBody` 批量分配提权卡 [[web-java-framework-spring-requestbody-mass-assignment-privilege-escalation]] 同根因（请求体整体绑定、缺字段白名单），本卡给出订单状态/数量经退款逻辑放大为资金损失的完整利用。
- 与 [[web-generic-payment-negative-quantity-offset]] 的区别：后者通过负数量/负数价格改变支付金额，本卡是更新接口把状态与数量写入已存在订单并借退款规则获利。
- 与 [[web-generic-sqli-nosql-document-mass-assignment]] 的区别：后者是 NoSQL 文档整包落库造成数据污染，本卡是业务订单模型绑定导致状态机与退款金额被篡改。

## 检测与防御

- 更新接口使用 DTO + 字段白名单/显式赋值，`status`、`quantity`、金额、内部参数等由服务端维护；禁止把请求体整体传入 ORM 更新。
- 状态机只允许后端按事件推进，客户端只能提交“申请退货”等意图而非目标状态；退款前与支付流水核对数量、单价和实付金额。
- 检测：订单更新请求中出现 `status`、`quantity`、`conversion_params` 等非表单字段；订单状态由客户端请求直接变更；退款金额与支付金额或物流状态不一致；同一用户短时间多次修改数量后退款。
