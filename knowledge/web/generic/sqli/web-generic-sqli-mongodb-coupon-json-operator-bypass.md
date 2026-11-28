---
id: web-generic-sqli-mongodb-coupon-json-operator-bypass
title: MongoDB 优惠券校验 JSON 操作符注入：删除引号提交 $ne 对象领取任意优惠券
type: scenario
domain: web
path: web/generic/sqli
technique: mongodb-coupon-json-operator-injection
aliases:
- 优惠券 NoSQL 注入
- coupon_code $ne
- JSON 值位置对象注入
- Burp 删除引号注入
- MongoDB 操作符绕过券码
- 任意优惠券领取
tags:
- web
- mongodb
- nosql
- injection
- operator-injection
- json
- coupon
- business-logic
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:08:54+08:00'
  notes: 已对照原文与全部25张截图核对：图09 payload列表含 {"":""}、{"":""}、{"":[1]}；图13/12 展示带引号时 422 invalid character '$' after object key:value pair；图15 {"":""} 返回200 回显 TRAC075/75；图16 apply_coupon 核销后 credit=115.0；图14 删除引号后的 $1245$ 占位与卡描述一致。未验证点：findOne/驱动行为为对回显结果的合理推断，未实际复现；原文所述 v1.1.2 为靶场发布版本，非该漏洞受影响版本，未设 affected_versions。
---

## 一句话结论

优惠券校验接口把请求体里的 `coupon_code` 值直接传入 MongoDB 查询；攻击者删掉 JSON 字符串两侧的引号、把值改成 `{"$ne":""}` 对象后，查询条件变成「券码不等于空」，命中任意一条优惠券记录，响应返回真实券码与面额，随后可正常核销领取。

## 原理

- JSON 请求体 `{"coupon_code":"1245"}` 的 value 位置可以放任意 JSON 类型。若后端把解析出的值直接用于构造 `findOne({coupon_code: value})`，且未校验它是字符串，那么 value 为对象时就会被 MongoDB 驱动当作查询操作符文档。
- `{"$ne":""}` 对所有非空券码恒为真，`findOne` 返回集合中的任意一条券记录；接口把命中的 `coupon_code`、`amount`、`CreatedAt` 一起返回，等于泄露了一张真实优惠券。
- 注入的关键在 JSON 语法层面：必须把请求模板里 value 两侧的引号删掉（Burp 里把 `"1245"` 改成占位符时连同引号一起替换），否则 `{"$ne":""}` 会被当成字符串字面量，服务端返回 422 `invalid character '$' after object key:value pair` 或 500，注入不成立。
- 拿到券码后调用正常的 apply_coupon 接口核销，余额 `credit` 增加，完成从注入到资金收益的闭环。
- 同理可用 `$gt`、`$nin`、`$regex` 等操作符：`{"$gt":""}` 匹配任意非空券码，`{"$regex":"^TRAC"}` 可按前缀筛选券码。

## 触发条件

- 后端为 MongoDB（或支持操作符文档的 NoSQL），优惠券校验把请求体字段值直接作为查询值，未做字符串类型校验。
- 接口接受 `application/json` 对象作为字段值（JSON 解析器允许嵌套对象），且不拒绝 `$` 开头键。
- 命中结果有回显：响应返回券码、面额等字段，或至少能区分命中/未命中。
- 存在后续核销接口，且拿到的券码可用于增加余额/抵扣；攻击者拥有普通账号。

## 利用步骤

1. 正常提交券码，抓包确认请求体为 `{"coupon_code":"1245"}`，路径如 `POST /community/api/v2/coupon/validate-coupon`。
2. 在 Burp 中把 value 改为占位符 `$1245$`（引号一并选中），payload 列表加入 `{"$ne":""}`、`{"$gt":""}`、`{"$nin":[1]}` 等。
3. 若直接发送带引号的编码 payload 得到 500 或 422（提示 `$` 字符非法），说明对象被当成了字符串；确认引号已删除、Content-Type 为 `application/json` 后重放。
4. 收到 200 且响应包含 `coupon_code`/`amount`（原文为 `TRAC075`、75），即注入成功。
5. 用该券码调用 `POST /workshop/api/shop/apply_coupon` 核销，请求体 `{"coupon_code":"TRAC075","amount":75}`，响应 `{"credit":115.0,"message":"Coupon successfully applied!"}`。
6. 查看用户 dashboard 的 `available_credit` 确认到账；可重复寻找其他券或组合 `$regex` 定向枚举高面额券。

## PoC

注入：

```http
POST /community/api/v2/coupon/validate-coupon HTTP/1.1
Host: target
Authorization: Bearer <token>
Content-Type: application/json

{"coupon_code":{"$ne":""}}
```

响应泄露任意券：

```json
{"coupon_code":"TRAC075","amount":"75","CreatedAt":"2022-08-10T04:00:39.78Z"}
```

核销：

```http
POST /workshop/api/shop/apply_coupon HTTP/1.1
Host: target
Authorization: Bearer <token>
Content-Type: application/json

{"coupon_code":"TRAC075","amount":75}
```

响应 `{"credit":115.0,"message":"Coupon successfully applied!"}`。

## 变体与关联

- 操作符变体：`{"$gt":""}` 命中任意非空券码；`{"$nin":[1]}` 排除指定值；`{"$regex":"^TRAC"}` 定向匹配前缀；布尔/时间盲注可逐字符还原券码。
- 与 [[web-generic-sqli-php-array-parameter-mongodb-operator-injection]] 的区别：后者用 PHP 查询串数组语法注入 `$ne`，本卡是在 JSON 请求体的值位置直接嵌入操作符对象，需要删除模板引号。
- 与 [[web-nodejs-mongodb-json-operator-injection-prefix-oracle]] 的区别：后者是 `$regex` 前缀盲注逐位取秘密，本卡用 `$ne` 恒真一步命中任意券并直接回显券码。
- 与 [[web-generic-sqli-nosql-document-mass-assignment]] 的区别：后者是文档整包落库污染字段，本卡是把用户输入当作查询操作符执行。

## 检测与防御

- 对 `coupon_code` 强制字符串类型（如 `String(value)`、显式类型校验），拒绝对象/数组类型；在进入查询前过滤 `$` 开头键。
- 查询层使用参数化/白名单构造，不要直接把请求体值作为查询文档；券码使用固定格式正则校验（如 `^[A-Z0-9]{6,12}$`）。
- 校验接口不要返回券面额/过期时间等敏感字段，只返回是否有效；核销接口校验券与用户的绑定关系与使用次数。
- 检测：validate/apply 请求出现非字符串 coupon_code、含 `$` 键的对象；同一账号高频尝试不同券码或异常券码命中；券码与请求用户行为不一致。
