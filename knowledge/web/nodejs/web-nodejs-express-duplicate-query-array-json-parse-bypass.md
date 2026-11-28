---
id: web-nodejs-express-duplicate-query-array-json-parse-bypass
title: Express 同名参数数组被 JSON.parse 隐式逗号拼接：绕过逗号与子串过滤构造 JSON
type: scenario
domain: web
path: web/nodejs
technique: express-duplicate-query-array-json-parse-bypass
aliases:
- 同名参数数组
- JSON.parse 数组
- 逗号过滤绕过
- query 参数重复
- Express qs 数组
tags:
- nodejs
- express
- qs
- json-parse
- type-juggling
- filter-bypass
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V804
  verified_at: '2026-11-15T06:09:51+08:00'
  notes: 已对照原文全文与 7 张图片核对：ctfshow-337 源码 /8c|2c|,//ig 过滤、payload ?query={"name":"admin"&query="password":"%63tfshow"&query="isVIP":true}、%22c 命中 2c 故把 c 编码为 %63 的解释均一致。本机 Node 语义验证：同名 query 参数被解析为数组，JSON.parse(数组) 经 ToString join 逗号得到完整对象，payload 可还原 password=ctfshow、isVIP=true。未验证点：Express 默认 parser 名称随版本为 qs/querystring，两者对重复键都产生数组，卡片按 qs 描述（原文年代 Express 4）可接受；未复跑面向目标 PoC；frontmatter 无 sources/source_url。
---

## 一句话结论

当 Node/Express 应用把 `JSON.parse(req.query.x)` 的结果当作结构化参数校验时，可以用多个同名参数让 `req.query.x` 变成字符串数组；`JSON.parse` 对非字符串参数会先做 ToString，数组被逗号 join 成完整 JSON，于是原始 URL 中不出现逗号和被禁子串也能拼出合法 JSON，绕过基于原始文本的逗号/关键字过滤。

## 原理

- Express 默认 query parser（qs）会把重复键解析为数组：`?query=a&query=b` 得到 `['a','b']`，而不是覆盖或只取第一个。
- `JSON.parse` 的规范行为：参数不是字符串时先做 ToString；`Array.prototype.toString` 调用 `join(',')`，把各元素用英文逗号连接后返回。
- 攻击者把目标 JSON 按“需要逗号的位置”切段，每段作为一个 `query=` 参数的值。原始请求中每段都不含逗号，逗号由数组 join 在服务端生成；如果过滤只看原始 URL 或逐个参数值，就看不到逗号。
- 示例把 `{"name":"admin","password":"ctfshow","isVIP":true}` 切成 `{"name":"admin"`、`"password":"ctfshow"`、`"isVIP":true}` 三段；第二、三段之间的逗号正来自 join。
- 若过滤还匹配逗号的 URL 编码 `2c`，可把相应字符单独百分号编码：例如把 `c` 写成 `%63`。注意 `%22c` 这段原始文本本身包含子串 `2c`，所以紧跟 `%22` 的 `c` 必须再编码，Express 解码后仍还原为 `"c`。
- 为什么成立：过滤器和业务使用了两个不同的解析视图——过滤器看原始/逐参数字符串，业务看 JSON.parse(数组) 的 ToString 结果；两边对“逗号”的可见性不一致。

## 触发条件

- 服务端对 `req.query` 直接 `JSON.parse`，且使用 Express 默认 query parser（重复键变数组）。
- 过滤/校验检查原始 URL、原始 query string 或单个参数值，而不是 JSON.parse 后的对象语义。
- 目标 JSON 可被切分成多个参数值，且每段单独都不含被禁字符或子串。

## 利用步骤

1. 确认参数进入 `JSON.parse`：发送重复参数观察报错或行为，判断是否被解析成数组。
2. 把目标 JSON 按逗号位置切段，每段作为一个同名 `query=` 参数（段边界选在 JSON 需要逗号的位置）。
3. 对触发过滤的字符做百分号编码（如 `c` 写成 `%63`），确保原始 URL 不含黑名单子串。
4. 发送请求，服务端把数组 join 后交给 `JSON.parse`，得到完整对象并通过校验。

## PoC

```http
GET /?query={"name":"admin"&query="password":"%63tfshow"&query="isVIP":true} HTTP/1.1
Host: target
```

```js
// 等价的服务端行为
const q = req.query.query;
// q = ['{"name":"admin"', '"password":"ctfshow"', '"isVIP":true}']
JSON.parse(q);
// => {"name":"admin","password":"ctfshow","isVIP":true}
```

## 变体与关联

- 变体：数组元素数量受 qs 的 arrayLimit/参数数量限制；目标若改用 `querystring` 模块、关闭重复键数组解析或显式拒绝数组，则失效。
- 变体：同类解析差异还包括 HPP（同名参数在不同层取值不一致）、参数名百分号编码、GET/POST 双份参数等，可用于 WAF 与业务之间的观点差。
- 关联：[[web-nodejs-express-object-tostring-md5-equal-bypass]]（另一类 Express 参数类型混淆：对象 ToPrimitive 导致哈希相等）、[[ctf-web-ezlog-prototype-inherited-nonce-query-array-traversal]]（Express 同名参数数组配合截断路径穿越读文件）、[[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]（HPP 参数不一致）。
- 边界：如果过滤在 JSON.parse 之后对对象逐字段做语义校验，本技巧只能绕过文本过滤，不能绕过字段值本身的检查。

## 检测与防御

- 防御：对 query 参数强制标量类型，`typeof x !== 'string'` 时拒绝；`JSON.parse` 前显式检查字符串类型；不要把 `req.query` 直接当结构化配置对象使用。
- 防御：WAF/校验应在解码并按与业务一致的解析方式（含重复参数处理）后再检查，避免“检查视图”与“执行视图”不一致。
- 检测：日志中同一请求出现多个同名参数且取值呈 JSON 片段形态；`JSON.parse` 报错率异常；短时间内大量带 `&query=` 重复参数的请求。
