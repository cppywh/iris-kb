---
id: web-generic-xss-csp-self-callback-perload-char-limit-staging
title: CSP default-src 'self' 下同源回调脚本多段分片：单段 7 字符限制时用多个 script 标签拼出 a=alert 与 a(13)
type: scenario
domain: web
path: web/generic/xss
technique: csp-self-callback-per-load-length-staging
aliases:
- CSP default-src self 绕过
- 同源回调脚本分片
- 单段长度限制 XSS
- 7 字符串 payload 拼装
- 多 script 标签全局变量拼接
- px.php callback
tags:
- web
- xss
- csp
- script-src
- same-origin
- length-limit
- javascript
- bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:02:34+08:00'
  notes: 已对照原文与全部21张图片核对：xsstest13 CSP 为 default-src 'self'（图05/11），7字符单段限制下 a=alert + a(13) 双 script 分片 PoC 与图12/14一致；dedup 与 csp-self-jsonp-callback-bypass 非同一链（本卡核心为跨段长度限制分片），dedup_review 理由成立；原文无组件版本，未设 affected_versions；未实际执行
---

## 一句话结论

当页面 CSP 为 `default-src 'self'`（内联脚本与事件处理器全被拦截），且同源存在把参数原样写入 JavaScript 响应的回调端点、但每次回调值只允许约 7 个字符时，可注入多个 `<script src="回调端点?callback=...">` 标签，利用所有外部脚本共享同一全局作用域，把 `a=alert` 与 `a(13)` 分两次载入执行，同时绕过 CSP 的内联限制与单段长度限制。

## 原理

- `default-src 'self'` 是 CSP 的兜底指令：没有单独配置 `script-src` 时，脚本加载也受它约束，只允许同源 URL 的脚本，内联 `<script>...</script>` 和 `on*` 属性会被拒绝执行（控制台报 `Refused to execute inline script because it violates the following Content Security Policy directive: "default-src 'self'"`）。这解释了为什么 HTML 注入明明成功写入 `<script>alert(1)</script>`，页面却毫无反应。
- CSP 限制的是脚本的**来源**而不是脚本的**内容**。同源服务器上任何返回 JavaScript 的 URL 都落在 `'self'` 白名单内。本例同源 `px.php?callback=` 把 `callback` 参数值原样写进响应体并作为代码返回，因此 `<script src="px.php?callback=...">` 相当于在页面里执行任意一段短表达式。
- 长度限制按「每次请求/每个注入段」计算，但同一页面加载的所有经典脚本共享同一个全局作用域：第一个脚本执行 `a=alert` 建立全局变量 `a`，第二个脚本里的 `a(13)` 能直接引用它。因此单段 ≤7 字符并不限制总代码量，只限制每段的写法。
- 注入的 `<script src>` 标签指向同源 URL，符合 `'self'`，标签本身能被解析加载；内联限制只拦住写在页面里的脚本体，拦不住外部同源脚本。

## 触发条件

- 存在 HTML 注入点（参数原样输出到页面），且 CSP 为 `default-src 'self'` 或 `script-src 'self'`，没有 nonce/hash/`strict-dynamic` 收窄。
- 同源存在内容可控的 JS 响应端点：`callback`、`cb` 等参数被原样拼进脚本响应，可直接用 `<script src>` 引用。
- 该端点对单次参数值有极短长度限制（本例 7 字符），但允许重复请求；页面允许注入多个 `<script src>` 标签。
- 端点无需认证，或受害者浏览器可直接访问；页面没有其他 CSP 指令（如 `require-trusted-types-for`）阻断注入。

## 利用步骤

1. 抓包确认响应头 CSP 为 `default-src 'self'`；在注入点写入 `<script>alert(1)</script>`，控制台出现 CSP 拒绝内联的报错，确认「HTML 注入存在但内联被拦」。
2. 寻找同源可控脚本端点：请求 `px.php?callback=1` 观察参数值原样出现在响应体中，并测出单次长度上限（本例为 7 字符）。
3. 第一个 `<script src>` 载入 `a=alert`（恰好 7 字符）：把全局变量 `a` 赋值为 alert 函数。
4. 第二个 `<script src>` 载入 `a(13)`（5 字符）：调用 `a(13)` 弹窗，证明代码执行。
5. 把 `a(13)` 替换为真实利用动作的分段版本：需要访问 `document.cookie` 等更长表达式时继续拆分，例如先 `b=document` 再 `b.cookie`，或用变量中转拼接。

## PoC

```text
http://target/xsstest13/?sss=111%3Cscript%20src=px.php?callback=a=alert%3E%3C/script%3E%3Cscript%20src=px.php?callback=a(13)%3E%3C/script%3E
```

渲染后的关键结构：

```html
<h3>alert(13) to win</h3>
111<script src="px.php?callback=a=alert"></script><script src="px.php?callback=a(13)"></script>
<script src="./px.js"></script>
```

同源回调端点被以脚本方式加载两次：第一次定义 `a=alert`，第二次执行 `a(13)`。

## 变体与关联

- 基础链：同源回调/JSONP 端点绕过 `script-src 'self'`，见 [[web-generic-xss-csp-self-jsonp-callback-bypass]]；本卡补充的是「单段长度只有 6~7 字符、必须跨多个 script 标签分片」的情形。
- 单段上限降到 6 字符时，连 `a=alert`（7 字符）都放不下，需要改用字符串加属性取值获得函数，见 [[web-generic-xss-no-eval-string-to-function-window-property]]。
- CSP 若放开 `unsafe-eval`，可用分片取得 `eval` 并把完整载荷外置到 iframe 的 `name`，见 [[web-generic-xss-csp-unsafe-eval-name-externalized-staged-eval]]。
- 与 [[web-generic-xss-iframe-name-eval-name-length-limit]] 同属「长度限制只约束注入点、不约束运行时载荷」的思路，但本卡在 HTML 注入 + CSP 外部脚本环境下完成分段。

## 检测与防御

- 检测：CSP 只有 `'self'`（或 `default-src 'self'`）且站点存在把 `callback` 参数原样拼进 JS 的端点；页面请求中出现多个指向同源回调端点的 `<script src>`，callback 值为 `a=alert`、`a(13)` 这类极短赋值/调用表达式。
- 检测：CSP 违规报告中出现内联脚本被拒后紧接同源脚本的异常加载序列。
- 防御：CSP 使用 nonce/hash 或 `strict-dynamic`，不要把 `'self'` 当作唯一信任源；对回调参数做严格标识符正则白名单（`^[A-Za-z_$][A-Za-z0-9_$.]*$`），禁止 `(`、`)`、`=` 等可执行字符。
- 防御：输出侧对注入点做上下文编码，从源头消除 HTML 注入；长度限制不能当作安全边界，它只约束单段写法。
- 防御：同源脚本端点返回 `Content-Type: application/javascript` 之外，仍应避免任何参数原样反射进响应体；可改用 CORS+fetch 替代 JSONP 式回调。
