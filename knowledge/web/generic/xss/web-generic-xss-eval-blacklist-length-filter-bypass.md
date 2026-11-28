---
id: web-generic-xss-eval-blacklist-length-filter-bypass
title: eval 黑名单与长度限制绕过：Function(/ALERT/.source.toLowerCase())、数字 toString 构造 alert、location.hash 夹带载荷
type: scenario
domain: web
path: web/generic/xss
technique: xss-eval-blacklist-length-filter-bypass
aliases:
- eval 黑名单绕过
- 关键字替换 alert 绕过
- Function source toLowerCase
- 数字 toString 进制构造关键字
- location.hash 夹带 XSS payload
- 长度限制绕过
tags:
- web
- xss
- javascript
- eval
- blacklist-bypass
- function-constructor
- location-hash
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V769
  verified_at: '2026-11-14T17:19:34+08:00'
  notes: 已对照原文 Level 7 Mafia 逐项核对：三个限制（截取长度 50、'"+-!\[] 替换为 _、alert 替换为 _）与原文一致；三种绕过 Function(/ALERT(1337)/.source.toLowerCase())()、eval(8680439..toString(30))(1337)、eval(location.hash.slice(1))#alert(1337) 与原文 payload 完全一致，8680439 按 30 进制 a=10/l=21/e=14/r=27/t=29 验算等于 alert，正则法长度 46 符合 50 截断；原理（字面量黑名单不匹配运行时值、fragment 不经过服务端过滤）自洽。原文无本地图片（正文图片为 csdn 外链未下载），0 图可读，作者 skipped 说明属实。原文未显式标注受影响版本，未设 versions。dedup recommendation=new，候选均 related（JS URL 字符过滤、hash jQuery sink、关键字字符串构造等），非同链。未执行 payload。
---

## 一句话结论

当反射点把参数直接送进 `eval`，同时做了“截断到 50 字符、把 `'"+-!\[]` 替换为 `_`、把 `alert` 替换为 `_`”这类字面量黑名单时，攻击者可以在运行时重建被过滤的关键字与字符：用正则源码重建函数名 `Function(/ALERT(1337)/.source.toLowerCase())()`、用数字进制转换得到 `alert`（`eval(8680439..toString(30))(1337)`）、或把真正的载荷放进 URL fragment 让 `eval(location.hash.slice(1))#alert(1337)` 读取，从而绕过长度与关键字过滤执行任意 JS。

## 原理

- **黑名单只匹配字面量，不匹配运行时值**：过滤器把 `alert` 替换为 `_`，但 JS 表达式可以先构造出 "alert" 字符串再当函数名使用；过滤器看到的源码里没有 `alert` 字面量（或大小写不同），最终运行时仍会执行。
- **正则源码法**：`/ALERT(1337)/` 是正则字面量，不含被替换的引号/加号/叹号/方括号；`.source` 返回 `"ALERT(1337)"`，`.toLowerCase()` 变成 `"alert(1337)"`，再交给 `Function(...)()` 编译执行。大小写不同的 `ALERT` 也常能躲过大小写敏感的关键字替换。
- **进制转换法**：JS 的 `Number.prototype.toString(radix)` 可按任意进制输出字符串；`8680439..toString(30)` 的结果正好是 `"alert"`（30 进制下 a=10、l=21、e=14、r=27、t=29），于是 `eval(8680439..toString(30))(1337)` 等价于 `alert(1337)`，全程没有出现关键字。
- **fragment 夹带法**：`location.hash`（`#` 之后的内容）不会发送给服务器，也不会进入查询参数的过滤逻辑；查询参数只保留 `eval(location.hash.slice(1))` 这一小段通过长度与字符过滤，真正的 `alert(1337)` 放在 `#` 后面，`slice(1)` 去掉 `#` 后交给 `eval`。
- **长度限制**：50 字符限制只限制注入到查询参数的部分；上述三种写法都能把被过滤的高风险片段移到运行时生成或 fragment，因此长度限制形同虚设。

## 触发条件

- 用户输入被直接拼进 `eval`/`Function` 的字符串参数（或等价动态执行 sink）。
- 防护为字面量黑名单（关键字替换、特殊字符替换、长度截断），未使用语义分析、AST 白名单或 CSP `unsafe-eval` 禁用。
- 过滤为大小写敏感或只替换一次时成功率更高；即使大小写不敏感，进制转换与 fragment 夹带仍可绕过。
- 浏览器允许 `eval`/`Function`（未启用严格 CSP 或 Trusted Types）。

## 利用步骤

1. 确认输入进入 `eval` 的位置与过滤规则：测试 `alert(1)` 是否被替换、长度截断在多少、哪些字符被替换。
2. 若 `alert` 被替换但大小写/正则/点号/括号可用，尝试正则源码法：
   `Function(/ALERT(1337)/.source.toLowerCase())()`
3. 若关键字被大小写不敏感替换，尝试进制转换法：
   `eval(8680439..toString(30))(1337)`
4. 若长度限制严格或特殊字符过滤较多，把主载荷放 fragment：
   `?<param>=eval(location.hash.slice(1))#alert(1337)`
5. 成功后把 `alert(1337)` 替换为真实利用代码（读取 cookie/DOM、发起请求、加载外部脚本）；注意 fragment 方案中浏览器不会把 `#` 后内容发给服务器，服务端日志与 WAF 看不到。

## PoC

```text
# 1) 正则源码 + 大小写重建（绕过 alert 关键字替换，长度约 46）
?mafia=Function(/ALERT(1337)/.source.toLowerCase())()

# 2) 数字 30 进制转 "alert"（绕过关键字+引号/特殊字符过滤）
?mafia=eval(8680439..toString(30))(1337)

# 3) URL fragment 夹带（绕过长度限制与查询参数过滤）
?mafia=eval(location.hash.slice(1))#alert(1337)
```

## 变体与关联

- 字符黑名单更严（过滤括号、点号、方括号等）时，可用 ES6 标签模板 `Function\`alert(1337)\`` 等无括号调用，见 `web-generic-xss-tagged-template-blacklist-bypass`。
- 仅过滤括号的 `javascript:` URL 场景可用 `throw onerror=alert,1337` + `toString` 覆写，见 `web-generic-xss-javascript-url-char-filter-throw-onerror-tostring`。
- 其它关键字构造函数：`String.fromCharCode(...)`、`atob('YWxlcnQ=')`、`window['al'+'ert']`、`this['con'+'structor']`；核心都是把字面量拆成运行时拼接。
- `location.hash` 作为 DOM XSS 输入源的通病见 `web-generic-xss-hash-route-param-jquery-html-sink`；本卡是把它当作 eval 的载荷通道。

## 检测与防御

- **根治**：不要对用户输入使用 `eval`/`Function`/`setTimeout(string)`/`setInterval(string)`；需要数据时用 `JSON.parse` 并做严格 schema 校验。
- 使用 CSP 禁用 `unsafe-eval`（`script-src` 不含 `unsafe-eval`，或用 nonce/hash 白名单），可同时阻断 `eval` 与 `Function` 执行。
- 过滤器采用白名单/语义解析而非黑名单；对大小写、编码、进制转换、fragment 输入统一处理；不要只做一次替换。
- 记录并监控 CSP violation report；对 `eval`/`Function` 调用做前端代码审计与运行时告警。
- 若必须动态执行，使用隔离的 Worker/沙箱与最小权限上下文，并禁止访问 cookie/DOM。
