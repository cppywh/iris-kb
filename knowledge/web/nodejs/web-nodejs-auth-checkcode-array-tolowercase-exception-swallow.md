---
id: web-nodejs-auth-checkcode-array-tolowercase-exception-swallow
title: Express 校验 try/catch 吞异常：checkcode 传长度 16 的数组使 toLowerCase 抛 TypeError，跳过比对直接返回 flag
type: scenario
domain: web
path: web/nodejs
technique: nodejs-array-tolowercase-exception-swallow
aliases:
- checkcode 数组绕过
- toLowerCase is not a function 绕过
- try catch 吞异常绕过
- Node 类型混淆校验绕过
- Express 校验 fail-open
- JSON body 数组类型攻击
tags:
- nodejs
- express
- auth-bypass
- type-confusion
- exception-handling
- fail-open
- json
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V771
  verified_at: '2026-11-14T17:30:50+08:00'
  notes: 已对照原文与图2/3/4核对：controller.js 的 try{toLowerCase}catch(__){} 后无条件执行 200+flag2；图3 传入首元素为正确字符串的16元素数组仍返回 flag2，图4 纯数字16元素数组同样返回；body-parser.json 接受数组。dedup 候选（Express 对象 toString/MD5 绕过、Java catch 鉴权绕过）非同一条链；dup-scan.json 无涉及本卡 pair。未复跑 PoC；无 sources/source_url。
---

## 一句话结论

当 Express 控制器把校验逻辑整体包在 `try{}catch(__){}` 里、并在 catch 之后继续走成功分支时，只要让校验过程中抛出异常即可跳过比对：把 JSON body 里的 `checkcode` 传成 16 个元素的数组，`checkcode.length===16` 成立，但数组没有 `toLowerCase()`，调用抛 `TypeError` 被空 catch 吞掉，代码继续执行到返回 flag 的语句。

## 原理

- 典型代码（原文）：

  ```js
  let checkcode = req.body.checkcode ? req.body.checkcode : 1234;
  if (checkcode.length === 16) {
    try {
      checkcode = checkcode.toLowerCase();
      if (checkcode !== "aGr5AtSp55dRacer") {
        res.status(403).json({"msg": "Invalid Checkcode1:" + checkcode});
      }
    } catch (__) {}
    res.status(200).json({"msg": "You Got Another Part Of Flag: " + flag2});
  }
  ```

- `body-parser.json()` 会把 `{"checkcode":[0,1,...,15]}` 解析为真正的 JS 数组；数组有 `length` 属性（元素个数 16），所以长度检查通过。
- 数组没有 `toLowerCase` 方法，调用即抛 `TypeError: checkcode.toLowerCase is not a function`；异常被 `catch(__){}` 静默吞掉。
- 关键缺陷是**成功响应写在 try/catch 之外**：无论比对是否通过、是否异常，只要长度检查通过都会走到 `res.status(200)...flag2`。异常不是“拒绝”，而是“跳过校验继续放行”，属于 fail-open。
- 即使 `toLowerCase` 换成任意只对字符串有效的方法（`match`、`slice`、`indexOf` 等），同样可用数组/对象触发异常；也可传 `{"length":16}` 的对象（无该组方法）绕过。
- 该模式在 JS 里很常见：`req.body` 的类型完全由客户端决定（JSON 可以是对象、数组、字符串、数字），任何假设“参数是字符串”的校验都可能被类型混淆击穿。

## 触发条件

- Node.js/Express 使用 `body-parser` 解析 JSON（或 urlencoded），允许数组/对象类型的参数。
- 校验逻辑在 `try` 中调用字符串方法，且 `catch` 为空或只记录日志。
- 成功响应/flag 返回位于 catch 块之后，未根据校验结果提前 return。
- 长度/格式检查只看 `.length` 等属性，不校验 `typeof`。

## 利用步骤

1. 观察接口接受的 Content-Type（application/json 或表单）。
2. 构造长度为 16 的数组，满足 `checkcode.length === 16`：
   `{"checkcode":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]}`
3. POST 到校验接口；`toLowerCase` 抛错被吞，响应直接返回第二部分 flag。
4. 若接口走 urlencoded，可用 `checkcode[]=0&checkcode[]=1&...` 生成数组（取决于解析器配置）。
5. 同理可尝试 `{"checkcode":{"length":16}}`、`checkcode[length]=16` 等对象形态。

## PoC

```http
POST /getflag2 HTTP/1.1
Host: target.example.com
Content-Type: application/json

{"checkcode":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]}
```

响应：

```json
{"msg":"You Got Another Part Of Flag: <flag2>"}
```

原文实测：数组长度 16 的请求直接返回 flag2；即使数组第一个元素是正确字符串，也因数组无 `toLowerCase` 而走异常路径。

## 变体与关联

- 变体：对象带 `length:16` 但无字符串方法；或传数字/布尔（若长度检查可满足）。
- 变体：`String.prototype` 方法被替换成抛错实现时同样触发 fail-open。
- 关联：[[web-generic-auth-servlet-null-role-fail-open]]（Java 中 null 角色放行的同族 fail-open 逻辑）。
- 关联：[[web-nodejs-express-object-tostring-md5-equal-bypass]]（Express 参数对象化造成的比较绕过）。

## 检测与防御

- 防御：入口做严格类型校验（`typeof checkcode === 'string'`，或用 zod/joi 等 schema 校验）；长度判断放在类型判断之后。
- 防御：校验失败立即 `return res.status(403)...`；不要把成功响应放在 try/catch 之后无条件执行。
- 防御：`catch` 中必须显式拒绝（返回 400/403）并记录异常，禁止空 catch 吞错。
- 检测：审计 `try{...}catch(__){}` 后紧跟 200/flag 返回的控制器；日志中出现 `toLowerCase is not a function`、`slice is not a function` 等 TypeError 且请求随后成功。
