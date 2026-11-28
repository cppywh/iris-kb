---
id: web-generic-xss-javascript-url-char-filter-throw-onerror-tostring
title: javascript 伪协议 URL 字符过滤绕过：throw onerror=alert 无括号调用 + toString 覆写与 window 字符串化隐式转换
type: scenario
domain: web
path: web/generic/xss
technique: javascript-url-char-filter-bypass
aliases:
- javascript 伪协议 URL XSS
- href javascript 协议注入
- 字符过滤绕过 alert 括号
- window.onerror 执行 alert
- toString 强制转换触发
- throw onerror payload
tags:
- xss
- filter-bypass
- javascript-url
- dom
- window-onerror
- type-coercion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V747
  verified_at: '2026-11-14T09:57:35+08:00'
  notes: 已对照原文与 img/01-61 核对：原 payload &'},x=x=>{throw/**/onerror=alert,1337},toString=x,window+'',{x:' 与卡内拆解/PoC 一致（() 被过滤、/**/ 代空格、逗号表达式给 window.onerror 赋 alert、toString 覆写+window 字符串化触发）；dedup 无同链。未验证点：PoC 未在本机执行。全库惯例无 sources/source_url，原文无受影响版本。
---

## 一句话结论

当用户输入被拼进 `href="javascript:..."` 的 JavaScript 源码且过滤了 `()`（无法直接写 `alert(1)`）时，可用 `throw/**/onerror=alert,1337` 把 `window.onerror` 指向 `alert` 并抛出异常触发无括号调用，再以 `toString=x` 覆写、`window+''` 强制类型转换触发自定义 `toString`，在单引号/&/逗号可用而括号不可用的过滤条件下完成 XSS。

## 原理

- **sink 形态**：页面输出 `<a href="javascript:fetch('/analytics', {method:'post',body:'/post?postId=3'}).finally(_ => window.location = '/')">`，`postId` 反射进 `body:'...'` 字符串；攻击者能闭合字符串后仍位于 `javascript:` URL 内执行任意 JS。
- **过滤边界**：fuzz 可知 `&`、单引号、逗号、等号、花括号等可用，空格和 `()` 被过滤——因此 payload 不能用 `alert(1)` 这种调用形式，也不能写 `x => {...}` 之外的普通带括号调用。
- **无括号触发 alert**：`throw/**/onerror=alert,1337` 中 `/**/` 代替空格；`onerror=alert,1337` 是逗号表达式，先把全局 `window.onerror` 赋值为 `alert` 函数引用（不调用），表达式返回 `1337`，随后 `throw 1337`。未捕获异常触发 `window.onerror` 处理器，浏览器自动以 `(message, source, line, col, error)` 调用它，于是 `alert` 被执行——整个过程不需要写 `alert(`。
- **强制类型转换链**：`toString=x` 把全局 `window.toString` 指向箭头函数 `x`；`window+''` 中 `window` 与字符串相加，JS 对对象做原始值转换时调用 `toString()`，即执行 `x`，`x` 体内的 `throw` 再次触发已指向 `alert` 的 `onerror`。这条链让 payload 在「只有赋值、逗号、运算符」的语法环境下仍能执行任意函数。
- **整体结构**：payload 依次为 `&'},`（闭合原对象/字符串并回到参数列表）、`x=x=>{throw/**/onerror=alert,1337},`（定义触发函数）、`toString=x,`（覆写转换器）、`window+'',`（触发转换）、`{x:'`（把后文吸收成对象字面量避免语法错误）。拼回原代码后整体仍是一个语法完整的表达式。

## 触发条件

- 反射点位于 `href="javascript:..."` 或类似脚本 URL 的字符串内部，单引号未编码、可闭合。
- 过滤/黑名单漏掉 `&`、逗号、等号、花括号、`/**/`、点号等；或只拦截 `alert(` 字面与括号。
- 无 CSP 禁止 `javascript:` URL（`script-src` 不含 `'unsafe-inline'` 时 `javascript:` 导航通常被拦）。

## 利用步骤

1. 观察输出上下文与过滤规则：确认 `postId` 进入 `javascript:` URL 的字符串；用字符集 fuzz（Burp Intruder）确认 `&`、`'`、`,`、`=`、`{}` 是否放行、`(` `)` 是否被过滤。
2. 闭合原字符串与对象：`&'},` 使后续内容回到 `fetch()` 参数列表。
3. 构造触发链：`x=x=>{throw/**/onerror=alert,1337}, toString=x,window+'',{x:'`。
4. 完整请求（URL 编码后）让受害者点击/访问。

## PoC

```text
/post?postId=3&'},x=x=>{throw/**/onerror=alert,1337},toString=x,window+'',{x:'
```

拼接后的目标页链接大致为：

```js
javascript:fetch('/analytics', {method:'post',body:'/post?postId=3&'},x=x=>{throw/**/onerror=alert,1337},toString=x,window+'',{x:''}).finally(_ => window.location = '/')
```

执行顺序：闭合对象 → 定义 `x` → `window.toString=x` → `window+''` 调 `x` → `throw 1337` → `window.onerror('Uncaught 1337'...)` → `alert`。

## 变体与关联

- 逗号表达式规避 `alert(` 字面特征的存储型场景见 `web-generic-xss-waf-cold-event-comma-operator-truncation`（冷事件 + 截断），本卡核心是 `onerror` 无括号调用与 `toString` 强制转换两级触发。
- `javascript:` 协议载体与 scriptless 执行面见 `web-generic-xss-scriptless-execution-vectors`。
- 字符串/模板上下文的基础闭合可参考 `web-generic-xss-javascript-context-injection`。

## 检测与防御

- 对所有进入 URL/属性上下文的输出做编码（URL 属性用 URL 编码并校验协议白名单，禁止 `javascript:`），从根上切断注入。
- CSP `script-src` 禁止 `'unsafe-inline'` 可阻断 `javascript:` 导航执行；对 `href` 仅允许 `http(s)` 协议。
- WAF 关注 `throw/**/onerror=`、`toString=`、`window+''` 等特征组合；字符过滤应采用语法层解析而非黑名单。
