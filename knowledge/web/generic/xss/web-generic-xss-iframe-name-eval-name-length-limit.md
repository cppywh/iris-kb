---
id: web-generic-xss-iframe-name-eval-name-length-limit
title: 长度受限的 script 注入点用 eval(name)：借 iframe name 携带任意长 JS 载荷
type: scenario
domain: web
path: web/generic/xss
technique: xss-length-limit-iframe-name-eval
aliases:
- eval(name)
- iframe name 载荷
- window.name 携带 payload
- 长度限制 XSS 绕过
- 10 字符 payload
tags:
- web
- xss
- javascript
- eval
- length-limit
- window-name
- iframe
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V801
  verified_at: '2026-11-15T04:48:04+08:00'
  notes: 已对照原文正文与全部18张图片核对；修正过滤字符串为含单引号（PHP源码 \' 转义，反引号未被过滤）；PoC未实际执行
---

## 一句话结论

当反射点位于 `<script>` 内且对注入内容做了极短长度限制（如 10 字符）时，可以只注入 `eval(name)` 这 10 个字符，再由攻击者页面用 `<iframe name="alert(2020)">` 把完整载荷放进目标窗口的 `window.name`，目标页执行 `eval(name)` 即执行任意 JS。

## 原理

- 注入点在 `<script>...</script>` 内部时，参数会被当作 JS 代码解析，长度限制只约束「直接写进脚本的字符数」，并不约束运行时可读到的其他数据。
- `eval(name)` 恰好 10 个字符：`name` 在浏览器中是对 `window.name` 的引用；`window.name` 是浏览上下文的名字，可由外部通过 `<iframe name="...">` 的 name 属性、`window.open(url, name)` 的窗口名任意设置，长度不受目标站过滤限制。
- 攻击者页面把 iframe 的 name 设为完整 JS（如 `alert(2020)`），iframe 加载目标页后，目标页脚本执行 `eval(name)`，等价于 `eval('alert(2020)')`，在目标源内执行。
- 因此长度过滤被「载荷外置到窗口名」绕过：短 payload 只负责读取外部通道，真正的代码在通道里。

## 触发条件

- 用户输入被原样拼接进 `<script>` 块（JS 代码上下文），且站点认为限制注入长度为 10 字符左右即可安全。
- 过滤字符集不拦 `eval`、`name`（本例筛选 `><+*/&|'^%!?=`，`()` 可用）。
- 页面未启用禁止 `unsafe-eval` 的 CSP；攻击者能把目标页嵌入自己的页面或命名窗口（反射型 URL 可被 iframe 引用即可）。

## 利用步骤

1. 确认参数值出现在 `<script>` 内且被截断或限制长度，测试可用字符（本例括号、字母可用，尖括号等被过滤）。
2. 在注入点只放 `eval(name)`（10 字符，满足限制）。
3. 构造攻击页面，把完整 payload 写在 iframe 的 name 属性上，src 指向带 `eval(name)` 的反射 URL。
4. 诱导受害者访问攻击页（或让 bot 打开），iframe 加载目标页时 `eval(name)` 执行 name 中的代码，完成弹窗/取 cookie/发请求。

## PoC

```html
<iframe name="alert(2020)" src="http://target/test/shortxss.php?px=eval(name)"></iframe>
```

等价思路：`window.open('http://target/test/shortxss.php?px=eval(name)', 'alert(document.domain)')` 也可给新窗口命名。

## 变体与关联

- 载荷通道换成 URL fragment：注入 `eval(location.hash.slice(1))`，完整代码放 `#` 后，服务端与过滤逻辑都看不到，见 `web-generic-xss-eval-blacklist-length-filter-bypass`（该卡面向黑名单+长度组合，本卡是 window.name 外置通道）。
- 通道还可换成 `top.name`/`parent.name`（目标页被嵌入时读取父窗口名）、cookie 等运行时可读数据。
- 若 `eval` 本身被过滤，可尝试 `setTimeout(name)`、`Function(name)()` 等动态执行入口（视长度与字符限制）。
- 与多点输出中转手法（`web-generic-xss-multi-point-eval-variable-relay`）同属「长度限制只约束注入点、不约束运行时载荷」的思路。

## 检测与防御

- 不要把关卡建立在长度限制上：任何进入 JS 上下文的用户输入都应使用 `JSON.stringify`/`json_encode` 输出为字符串字面量，禁止直接拼接为代码。
- 用 CSP 禁止 `unsafe-eval`（`script-src` 不含 `unsafe-eval`、`unsafe-inline`），可阻断 `eval`/`Function` 类执行。
- 过滤器做上下文相关的白名单/编码，而非黑名单+长度；同时审计页面是否把 `window.name` 等外部可控值当代码使用。
