---
id: web-generic-xss-csp-unsafe-eval-name-externalized-staged-eval
title: CSP 'unsafe-eval' 下分段取得 eval 并执行 iframe name 外置载荷：单段 6 字符绕过长度限制
type: scenario
domain: web
path: web/generic/xss
technique: csp-unsafe-eval-staged-eval-name-externalization
aliases:
- unsafe-eval CSP 绕过
- 分段取 eval
- eval(name) CSP
- iframe name 外置载荷
- 6 字符长度限制
- 分片拼接 alert(15)
tags:
- web
- xss
- csp
- unsafe-eval
- eval
- length-limit
- window-name
- bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:02:36+08:00'
  notes: 已对照原文与全部21张图片核对：xsstest15 CSP 为 default-src 'self' 'unsafe-eval'（图15），6字符上限下 a=eval/b=name/a(b) 与字符串分片 %252B 双重编码 PoC 与图16-18一致；与 iframe-name-eval-name-length-limit 非同一链（eval 本身需分段取得），dedup_review 理由成立；原文无组件版本；未实际执行
---

## 一句话结论

当 CSP 允许 `unsafe-eval` 但内联脚本仍被拦截、且同源回调脚本每次只能带 6 个字符时，可以分多次载入同源脚本，先 `a=eval`、再 `b=name`，最后 `a(b)`，用 `eval(window.name)` 执行攻击者 iframe 的 `name` 属性里携带的任意长 JavaScript，长度限制被完全绕开。

## 原理

- CSP 同时出现 `default-src 'self'` 与 `'unsafe-eval'` 时：外部脚本只能来自同源，`eval`/`Function` 这类动态求值被允许，但内联 `<script>...</script>` 仍然被 `'self'` 拒绝。因此不能直接写 `eval(name)`，但可以「先拿到 eval 函数，再调用」。
- `eval(name)` 共 10 个字符，超过单段 6 字符上限；把它拆成三次同源脚本加载即可：`a=eval`（6 字符）把全局变量 `a` 指向 eval 函数，`b=name`（6 字符）把全局变量 `b` 指向当前窗口的 `window.name`，`a(b)`（4 字符）等价于 `eval(window.name)`。
- `window.name` 是浏览上下文的名字，攻击者页面可通过 `<iframe name="alert(15)">` 任意设置，长度不受目标站过滤与 CSP 限制；目标页被嵌入后 `eval(name)` 就在目标源里执行 name 中的完整代码。
- 分片之所以可行，是因为同一页面所有经典脚本共享全局作用域：前一段建立的变量 `a`、`b` 在后一段仍可见；每段都只是同源白名单内的合法外部脚本。
- 变体思路是用 `+` 逐段拼字符串：`a=\`al\``、`b=\`er\``、`c=\`t(\``、`d=\`15\``、`e=\`)\`` 先造碎片，再 `f=a+b`、`g=c+d`、`h=f+g`、`i=h+e` 拼出 `alert(15)`，最后 `j=eval`、`c=j(i)` 执行。`+` 在浏览器 URL 编码一次、在 script src 参数里再编码一次，所以需要双重 URL 编码（`%252B`）。

## 触发条件

- CSP 为 `default-src 'self' 'unsafe-eval'`（或 `script-src 'self' 'unsafe-eval'`），内联脚本被拦，但 `eval` 未被禁用。
- HTML 注入点可用，且同源存在参数原样反射进 JS 的回调端点，可重复以 `<script src>` 加载；单次回调值长度上限约 6 字符。
- 攻击者能把目标页嵌入自己的页面并用 iframe `name` 设置任意字符串（反射型 URL 即可），或目标页已有可控的 `window.name` 来源。
- 页面没有 nonce/hash/strict-dynamic 等收窄策略，回调端点无需认证。

## 利用步骤

1. 确认 CSP 头包含 `unsafe-eval` 且内联脚本被拒；确认同源回调端点单次长度上限（本例 6 字符）。
2. 构造攻击页面，把完整 payload 写在 iframe 的 `name` 属性上：`<iframe name='alert(15)' src='目标页?sss=...'>`。
3. 在目标页注入参数中依次放入三段同源脚本：`px.php?callback=a=eval`、`px.php?callback=b=name`、`px.php?callback=a(b)`。
4. iframe 加载目标页后，三段脚本顺序执行，`eval(name)` 执行 `alert(15)`；把 name 换成读取 cookie、发起请求等真实利用代码。
5. 若 name 通道不可用，改用分片字符串拼接变体：多个 ≤6 字符的赋值片段 + `+` 连接 + 最后 `eval` 调用，注意 `+` 需双重 URL 编码。

## PoC

iframe name 外置法：

```html
<iframe name='alert(15)' src='http://target/xsstest15/?sss=%3Cscript+src=%22px.php?callback=a=eval%22%3E%3C/script%3E%3Cscript+src=%22px.php?callback=b=name%22%3E%3C/script%3E%3Cscript+src=%22px.php?callback=a(b)%22%3E%3C/script%3E'></iframe>
```

分片拼接法（节选，`+` 为 `%252B`）：

```text
...?sss=11%<script/src=px.php?callback=a=`al`></script><script/src=px.php?callback=b=`er`></script><script/src=px.php?callback=c=`t(`></script><script/src=px.php?callback=d=`15`></script><script/src=px.php?callback=e=`)`></script><script/src=px.php?callback=f=a%252Bb></script><script/src=px.php?callback=g=c%252Bd></script><script/src=px.php?callback=h=f%252Bg></script><script/src=px.php?callback=i=h%252Be></script><script/src=px.php?callback=j=eval></script><script/src=px.php?callback=c=j(i)></script>
```

最终等价于执行 `eval("alert(15)")`。

## 变体与关联

- 基础链：同源回调端点绕过 `script-src 'self'`，见 [[web-generic-xss-csp-self-jsonp-callback-bypass]]；本卡解决的是「内联被禁 + 单段 6 字符」下如何调用 eval。
- `eval(name)` 作为长度限制外的载荷通道，通用形式见 [[web-generic-xss-iframe-name-eval-name-length-limit]]；本卡把 eval 本身也做成需要分片取得的对象，适用于无法直接写 `eval(...)` 的 CSP 环境。
- 若 CSP 不包含 `unsafe-eval`，eval 路线失效，需改用全局对象属性取值获得函数，见 [[web-generic-xss-no-eval-string-to-function-window-property]]。
- 直接赋值 `a=alert` 可行的 7 字符场景见 [[web-generic-xss-csp-self-callback-perload-char-limit-staging]]。
- 字符串碎片拼接的通用关键字构造技巧（`window['al'+'ert']` 等）在 [[web-generic-xss-eval-blacklist-length-filter-bypass]] 中也有讨论，本卡依赖页面全局变量而不仅靠表达式内拼接。

## 检测与防御

- 防御：CSP 不要启用 `unsafe-eval`；脚本使用 nonce/hash 或 `strict-dynamic`，并把内联与外部来源都收窄到带 nonce 的脚本。
- 防御：杜绝同源回调端点把参数原样反射进 JS 响应；必须保留时对回调名做严格标识符白名单，禁止括号、等号、反引号等可执行字符。
- 检测：页面加载多个指向同源回调端点、且回调值为 `a=eval`、`b=name`、`a(b)` 这类超短赋值/调用的 `<script>`；CSP 违规报告后紧跟异常同源脚本加载序列。
- 检测：iframe 的 `name` 属性包含 `alert(`、`fetch(`、`document.cookie` 等脚本片段，且 src 指向业务页面。
- 检测：审计前端是否把 `window.name` 当代码执行（`eval(name)`、`Function(name)`、`setTimeout(name)`）。
