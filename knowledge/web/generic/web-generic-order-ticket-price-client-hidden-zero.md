---
id: web-generic-order-ticket-price-client-hidden-zero
title: 下单表单隐藏域 ticket_price 可改：客户端单价传 0 实现 0 元购
type: scenario
domain: web
path: web/generic
technique: client-supplied-price-hidden-field-tamper
aliases:
- bWAPP Order Tickets
- 票价篡改 0 元购
- ticket_price 隐藏域
- 客户端单价信任
- 前端改价
tags:
- web
- business-logic
- price-tamper
- hidden-field
- e-commerce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V778
  verified_at: '2026-11-14T19:16:31+08:00'
  notes: 已对照原文核对：原文为 bWAPP Insecure DOR (Order Tickets) 浅记录，Low 级票价在前端隐藏域、改 ticket_price=0 实现 0 元购，Medium/High 服务端定价后失效，卡片表述一致；本篇 0 图（外链 CSDN 未抓取），ticket_price/insecure_dor_3.php 字段与路径依据 bWAPP 公开源码，未在目标环境复跑。两处 merge（改密隐藏 login→authenticated-change-password-idor、Reset Secret XML login→password-reset-username-tampering）根因同为凭证变更/恢复接口信任客户端 username，合理。
---

## 一句话结论

下单页面把票的单价放在前端隐藏表单域 `ticket_price` 中随订单提交，服务端直接用该值计算总价而不与商品库价格比对；攻击者把单价改成 0（或任意低价）即可零成本下单，形成 0 元购。

## 原理

- 订单总价应由服务端按商品 ID/数量从可信价格源计算。该实现把单价作为客户端字段回传，说明服务端信任前端提交的价格。
- hidden 域只是 UI 属性：代理改包即可修改，无需页面可编辑；服务端如果只校验数量和库存而忽略单价来源，就会落库一个 0 元订单。
- 与支付金额篡改同类但 sink 不同：这里篡改的是下单/订单创建阶段的商品单价，而不是支付拉起接口的 totalAmount；修复方式都是把价格绑定到服务端商品记录。

## 触发条件

- 下单/结算请求中包含客户端提交的 price/amount 字段（hidden、JSON、数组元素均可）；
- 服务端未用商品 ID 回查价格，或未校验提交价与商品价一致；
- 订单创建成功即视为履约（或支付环节不再复核金额）。

## 利用步骤

1. 正常下单并抓包，观察请求体中的 `ticket_price`（如 15）与数量；
2. 把单价改为 0（或 0.01），其余字段保持不变；
3. 重放请求，服务端按篡改后价格生成订单，总额为 0；
4. 完成订单流程，确认 0 元出票/发货（原文 Medium/High 将价格放到服务端后该方法失效）。

## PoC

```http
POST /bwapp/insecure_dor_3.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

ticket_quantity=1&ticket_price=0&action=order
```

（原文为 bWAPP Order Tickets 练习：Low 级别票价在前端隐藏域，Medium/High 改为服务端定价。）

## 变体与关联

- 变体：单价/总价放在 JSON 数组（如 `items[0].price`）、GraphQL 入参或客户端计算后的 total 中；负数单价/数量凑单可反向抵扣。
- 关联：支付金额篡改（支付拉起接口信任 totalAmount、未绑定订单）、购买数量整数溢出价格回绕、优惠券叠加。

## 检测与防御

- 检测：下单请求中出现 price/amount 且与商品库价格不一致；0 元或异常低价订单告警。
- 防御：价格只从服务端商品/购物车记录计算，客户端字段仅作展示或直接丢弃；服务端校验订单金额>0 并与商品价一致；支付环节再次复核订单应付金额。
