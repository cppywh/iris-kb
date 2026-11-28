---
id: web-generic-xss-eval-location-pathname-nginx-percent2f-js-syntax
title: eval(location.pathname) 路径注入 XSS：nginx 解码 %2f 造成服务端目录合法而浏览器 JS 看到非法字符，用注释/正则/除法补成合法表达式
type: scenario
domain: web
path: web/generic/xss
technique: eval-location-pathname-nginx-percent2f-path-injection
aliases:
- eval(location.pathname) XSS
- location.pathname 注入
- nginx %2f 解码
- 路径 XSS
- JS 注释构造合法路径
- xsstest11 xsstest12
tags:
- web
- xss
- dom-xss
- location-pathname
- eval
- nginx
- url-decoding
- javascript-syntax
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V802
  verified_at: '2026-11-15T06:06:05+08:00'
  notes: 已对照原文全文与22张本地截图核对：图01源码 eval(location.pathname)、图06 nginx %2f 解码资料、图07 Server nginx、图08 pathname 保留 %2f、图09 语法错误、图10/11 第一题弹窗与正则尾、图12 xsstest12 源码(substr(0,17) 正则)、图13-20 构造过程与最终 alert(12)、图21/22 读者短解；payload 字符串、目录归一化与 var/**/ 补 ..%2f 细节一致。dedup 复核(重跑无报错)除自身外均 related/new，dup-scan 无相关 pair；无受影响版本，affected_versions 不适用。未验证点：未在本机复现 eval 路径注入，SAE 对 // 的目录解析行为依赖原文环境
---

## 一句话结论

当页面用 `eval(location.pathname)` 把 URL 路径当 JavaScript 执行时，浏览器返回的 pathname 保留 `%2f` 原文而 nginx 会先把 `%2f` 解码成 `/` 再解析目录：攻击者可以构造「nginx 视角解析到真实存在的目录、浏览器 eval 视角是含 `%2f` 等非法字符的字符串」的路径，再用 `/* */` 注释、正则字面量 `/.../`、除法运算符和 `//` 行注释把路径补成合法 JS，从而在受害者浏览器执行任意脚本；若页面还加了路径前缀正则校验，可通过在多段前缀中多插一个 `/` 保持匹配，并用 `var/**/` 定义变量、按新增目录层数补 `..%2f`。

## 原理

- **sink 与数据流**：页面把 `location.pathname` 直接交给 `eval`。`location.pathname` 只包含域名后的路径部分，不含 `location.search` 与 `location.hash`，所以 payload 必须写进路径本身。
- **矛盾点**：往路径里塞 JS 代码会让服务器找不到对应目录而 404；而能通过路由的普通路径又不符合 JS 语法。解题关键是让「服务器看到的路径」与「浏览器 JS 看到的字符串」产生差异。
- **nginx 的 %2f 解码差异**：浏览器在 `location.pathname` 中保留 `%2f` 原文（不会自动解码成 `/`），而 nginx 在解析请求前会把 `%2f` 解码为斜杠后再做目录与 `..` 归一化（Apache/IIS 不做这个解码）。因此 `/test/xsstest11/1111111111%2f..%2f` 在服务端等价于 `/test/xsstest11/1111111111/../`，归一化后落到真实存在的 `/test/xsstest11/`；在浏览器中 eval 的却是带 `%2f` 的原始字符串。
- **为什么需要语法构造**：`%` 在 JS 中是取模运算符，`%2f..` 这类片段会直接语法错误；直接用 `../` 又会被浏览器/服务端提前归一化、丢失注入内容（URL 中目录解析优先级高，断点可看到 pathname 已回到 `/test/xsstest11/`）。
- **第一题（无前缀校验）的构造**：`/*/..%2ftest/xsstest11/*/alert(11);/..%2f../`
  - 服务器视角：把 `%2f` 换成 `/` 得 `/*/../test/xsstest11/*/alert(11);/../../`，`../` 来回跳转后归一到真实目录 `/test/xsstest11/`，不会 404；
  - JS 视角：`/*/..%2ftest/xsstest11/*/` 是块注释，随后 `alert(11);` 执行，结尾 `/..%2f../` 被解析为正则表达式字面量，整串语法合法。
- **第二题（前缀正则校验）的构造**：源码为
  ```js
  if (/\/xsstest12\//.test(location.pathname.substr(0, 17))) {
      eval(location.pathname)
  }
  ```
  前 17 个字符内必须出现 `/xsstest12/`。正常前缀 `/test/xsstest12/` 恰好 17 字符，payload 无处插入；但在 `/test/` 后多插一个 `/` 得到 `/test//xsstest12/...`，前 17 字符为 `/test//xsstest12/`，仍匹配正则。JS 侧 `/test/` 被解析为正则字面量，后续 `/` 按除法运算符处理，路径前缀不再造成语法错误。
  - `alert(12)` 之后的 `/..%2f` 仍导致语法错误（`/..` 被当正则、`%2f` 非法）；用 `//` 行注释吃掉尾部，但 SAE 上 `//` 会被当成目录段、需要多跳一层，最终用 `//..%2f..%2f`。
  - `xsstest12` 在 JS 中以变量形式出现会报 ReferenceError；用 `var` 定义。浏览器会把空格编码成 `%20` 造成语法错误，改用 `/**/` 代替空格；`/**/` 又引入两个目录段，需要再补两个 `..%2f`。
  - 最终：`/test//xsstest12/alert(12);var/**/xsstest12=1//..%2f..%2f..%2f..%2f`。
- **成立条件**：sink 为 `eval(location.pathname)` 或等价的路径求值；前置服务器为 nginx（会解码 `%2f`）；路径归一化后必须能落到一个真实存在的文件/目录（通常是挑战自身目录或任意存在的静态目录）；无 CSP 禁止 eval（未启用无 unsafe-eval 的 CSP）。

## 触发条件

- 页面存在 `eval(location.pathname)`（或 `setTimeout`/`Function` 等以 pathname 为代码的等价写法），且攻击者可让受害者访问任意路径的 URL。
- 前置 Web 服务器为 nginx，会对 `%2f` 解码后再做目录归一化；路径经 `..` 归一化后可指向真实存在的目录（不存在则 404）。
- 页面没有 CSP `script-src` 阻止 `eval`（无 `unsafe-eval` 时会被 CSP 拦截）。
- 若有路径前缀校验，校验只检查字符串前缀而未限制 `%2f`/额外斜杠/特殊字符。

## 利用步骤

1. 访问页面确认源码为 `eval(location.pathname)`，抓包看 `Server: nginx` 及 `%2f` 是否被服务端解码（对比 404 响应里的请求路径）。
2. 先构造能通过目录解析的路径：用 `%2f` 替代 `/` 写 `..` 跳转，保证服务端归一到存在的目录（如 `/test/xsstest11/`）。
3. 按 JS 语法切分路径：用 `/*...*/` 注释掉不含法的前缀，用 `/.../` 正则字面量或 `/` 除法消耗尾部斜杠，用 `//` 行注释吞掉剩余内容，中间放 `alert(11);` 验证。
4. 若存在前缀正则校验：在受校验的前缀内多插一个斜杠保持匹配（如 `/test//xsstest12/`），校验后的内容用 `/**/` 代替空格、`var` 定义被当作标识符的路径段、并相应补足 `..%2f` 跳目录。
5. 用弹窗确认执行后，把 `alert` 替换为窃取 Cookie/发起请求等真实载荷。

## PoC

第一题（无前缀校验）：

```text
http://target/*/..%2ftest/xsstest11/*/alert(11);/..%2f../
```

第二题（前缀 17 字符正则校验）：

```text
http://target/test//xsstest12/alert(12);var/**/xsstest12=1//..%2f..%2f..%2f..%2f
```

更短解（ES6 解构赋值定义变量）：

```text
http://target/test//xsstest12/alert(12);var[xsstest12]=/..%2f/
```

第一题更短解（`//` 行注释吃尾部，再构造合法目录）：

```text
http://target/test/;alert(11)//..%2f../xsstest11/
```

以上均在原文截图中实测弹窗成功；实际使用时需按目标真实目录调整 `..%2f` 层数与路径前缀。

## 变体与关联

- 同一思路可用于任何「URL 路径被当作代码执行」的 sink（`eval`、`Function`、`setTimeout` 字符串参数），核心都是利用服务端与浏览器对路径解码/归一化的差异。
- 若路径前缀校验不是正则而是长度或后缀检查，可先定位校验只作用于首段的弱点，再用 `%2f` 把注入内容藏在被校验段之后。
- 文章同系列还给出其它 JS 表达式上下文的解：把模板字符串放在最外层包裹（`...${`${`<!--<script>`）以忽略引号/字符语法、以及两次注释符配合（`*/{alert(1);';/*';//`）等，适用于注入点位于 JS 字符串/模板拼接中的情形，思路相近但上下文不同。
- `%2f` 解码差异也大量用于 nginx 路径穿越/WAF 绕过，见 [[web-generic-file-inclusion-nginx-alias-off-by-slash-traversal]] 与 [[web-generic-auth-nginx-request-line-path-normalization-bypass]]。

## 检测与防御

- 防御：禁止 `eval(location.pathname)` 等把 URL 当代码执行；路由派发改用固定映射表/`switch`，只接受预定义路由名。
- 防御：开启 CSP 且 `script-src` 不含 `unsafe-eval`，可让 `eval` 直接失效；避免内联脚本。
- 防御：如确需读取路径，先 `decodeURIComponent` 后做白名单校验，不接受含 `%`、`%2f`、引号、分号、括号的路径。
- 检测：URL 路径中出现 `%2f`、`%252f` 与 JS 关键字/符号组合（`alert(`、`/*`、`*/`、`;var`、`//`、`(`、`)`）；同一路径既请求 200 又带明显 JS 片段。
- 检测：Web 日志中 `..%2f` 与代码片段混合的异常路径、频繁 404 后突然 200 的路径探测；WAF 增加对路径中 JS 元字符的规则。
- 检测：检查前端代码中所有 `eval(`/`new Function(`/`setTimeout(` 字符串参数来源，重点审计 `location.*`。
