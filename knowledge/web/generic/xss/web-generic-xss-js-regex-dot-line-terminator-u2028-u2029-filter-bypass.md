---
id: web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass
title: JS 正则点号不匹配行终止符：注入 U+2028/U+2029 截断贪婪匹配，绕过问号前缀过滤实现路径参数注入 XSS
type: scenario
domain: web
path: web/generic/xss
technique: js-regex-dotall-line-terminator-u2028-bypass
aliases:
- U+2028 正则绕过
- U+2029 行分隔符
- 点号不匹配换行
- replace(/.*\?/,) 绕过
- xsstest6
- 问号过滤绕过
tags:
- web
- xss
- javascript
- regex
- line-terminator
- u2028
- bypass
- location-hash
- jquery
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V802
  verified_at: '2026-11-15T06:09:38+08:00'
  notes: 已对照原文全文与32张本地截图核对：图01/14 源码(orguin=$.Tjs_Get("uin")、orguin<=0 跳 user.php、document.write 拼 decodeURIComponent(orguin))、图04/05 str.replace(/%/g,"") 与 str.replace(/.*\?/,"")、图18/22 MDN 点号不匹配行终止符、图19/24 U+2028 截断、图25 弹窗、图26/27 user.php callback 7 字符限制(8 字符报 error)、图29-31 iframe $(name) 变体、图32 新版 Chrome 将 hash 中 U+2028 编码为 %E2%80%A8 失效。修正两处正文：①orguin 解码值只拼进 document.write 的 script src，window.location 仅在 orguin 为空时跳转固定 user.php?callback=；②$(name) 为 7 字符而非 5 字符。dedup 复核除自身外均 related/new，dup-scan 无相关 pair；confidence medium 与浏览器限制注明合理。未验证点：旧版 Chrome/IE 未复现
---

## 一句话结论

当前端用 `str.replace(/.*\?/, "")` 删除问号前内容来阻断参数注入、并先全局删除 `%` 防止编码绕过时，可以在第一个 `?` 之后插入 JS 行终止符 U+2028（或 U+2029）：正则的点号不匹配行终止符，贪婪匹配无法越过它，只会删掉行终止符之前的部分，后面携带 `?` 的参数被完整保留；在旧版 Chrome、IE 等不对 `location.hash` 特殊字符做 URL 编码的浏览器中，可把 U+2028 放进 hash，进而用 `decodeURIComponent` 拼出的脚本路径与回调完成 XSS。

## 原理

- **过滤代码**：目标页面从 `location.hash`（无 `#` 时取 `location.search`）取参数字符串后依次执行：
  1. `str = str.replace(/%/g, "")`：删除所有百分号，封死 URL 编码（`%3f`、`%0a` 等）绕过；
  2. `SERVER_TEMP = $.Tjs_HtmlEncode(str.replace(/.*\?/, ""))`：删除问号及其前面的全部内容；
  3. 按 `&amp;` 拆分并取 `uin` 参数值。
  后续把该值 `decodeURIComponent` 后拼进 `document.write` 的 script src（模板为 `http://.../pxpath/<decodeURIComponent(orguin)>&<Math.random()>`）；`orguin` 为空时则执行 `window.location='./user.php?callback='` 跳转。
- **为什么正则可绕**：JS 正则中的 `.` 默认匹配「除行终止符之外的任意字符」，且未带 `s`（dotAll）标志；贪婪的 `.*` 遇到行终止符就停止。若字符串是 `11?<U+2028>&uin=../user.php?callback=alert()`，`.*\?` 只能匹配到行终止符前的 `11?`，删除后剩下 `<U+2028>&uin=../user.php?callback=alert()`，`uin` 的值里于是保留了第二个 `?`。
- **为什么不直接用换行**：`%` 已被全局删除，`%0a` 无法进入；浏览器地址栏也不接受原始 `\n`/`\r`（通过 JS 给 `location` 赋值时会被再次编码），而 ` `（行分隔符）与 ` `（段分隔符）在旧浏览器的 hash 中可以原样保留，恰好是点号不匹配的另外两种行终止符。
- **注入后的链**：`uin=../test/xsstest6/user.php?callback=alert()` 经路径穿越让脚本 src 落到同站 `user.php`，其 `callback` 参数被反射进 JS 执行；`user.php` 对 callback 有 7 字符长度限制，`alert()` 恰好 7 字符，`alert(1)` 超长会报错。
- **长度限制的两种绕过**：一是借前序题目的 php 跳转携带完整 payload；二是让回调值为 `$(name)`（7 字符），再用 iframe 的 `name="<img src=x onerror=alert(1)>"`，页面执行 jQuery `$()` 选择器时把 name 里的 HTML 创建成元素并触发 `onerror`。
- **成立条件**：过滤顺序为先删 `%` 再跑无 `s` 标志的 `.*\?` 正则；`location.hash` 能携带原始 U+2028/U+2029（旧 Chrome、IE 等；现代 Chrome 会把 hash 中的特殊字符 URL 编码成 `%E2%80%A8`，随后被 `%` 过滤删除，导致失效）；注入值最终进入脚本 src/回调等可执行 sink。

## 触发条件

- 页面 JS 读取 `location.hash`/`location.search` 后用 `.*` 类正则做「删除问号前内容」等安全过滤，且先删除了 `%`。
- 目标浏览器保留 hash 中的原始 U+2028/U+2029（旧版 Chrome、IE；现代浏览器多数已编码，需按版本确认）。
- 攻击者可诱导受害者访问含行分隔符的 URL，或能在受害页面的 JS 上下文中设置 `location`（如配合其它注入点）。
- 后续 sink 存在把解码后的值拼入 URL/脚本路径/回调的环节，且存在可执行的回调反射点或 jQuery `$()` 选择器 sink。

## 利用步骤

1. 阅读前端取参逻辑，确认过滤顺序：先 `replace(/%/g,"")` 再 `replace(/.*\?/,"")`，且正则无 `s` 标志。
2. 在第一个 `?` 之后插入原始 U+2028（UTF-8 字节 `E2 80 A8`），构造 `#11?<U+2028>&uin=../user.php?callback=alert()`。
3. 在支持原始行分隔符的浏览器中访问该 URL（或通过控制台 `location="..."` 赋值，JS 字符串里写 ` `）。
4. 确认 `uin` 值保留了 `?`，脚本 src 经 `../` 落到回调页并执行 `alert()`。
5. 若回调有长度限制，改用 `callback=$(name)` + iframe `name` 携带完整 `<img onerror>` 载荷，利用 jQuery `$()` 创建元素触发执行。

## PoC

通过控制台给 location 赋值（旧 Chrome/IE 可直接用含原始 U+2028 的链接）：

```js
location="http://target/test/xsstest6/?#11? &uin=../test/xsstest6/user.php?callback=alert()"
```

绕过 7 字符回调长度限制（jQuery `$()` 选择器创建元素）：

```html
<iframe id="px" name="<img src=x onerror=alert(1)>" src=""></iframe>
<script>
document.getElementById("px").src="http://target/test/xsstest6/?#11? &uin=../test/xsstest6/user.php?callback=$(name)";
</script>
```

U+2029 效果相同。现代 Chrome 会把 hash 中的 U+2028 编码为 `%E2%80%A8`，经 `%` 过滤后失效，复现需旧浏览器或浏览器未编码该字符的场景。

## 变体与关联

- 任何未加 `s` 标志的 JS 正则中的 `.` 都会被 `\n`、`\r`、U+2028、U+2029 截断；若注入点不在地址栏而能携带 `\n`/`\r`（请求体、响应头、已解码参数），直接用普通换行即可绕过同类 `.*` 匹配。
- jQuery `$()` 选择器把 HTML 字符串创建为元素的 DOM XSS 通用形式见 [[web-generic-xss-jquery-selector-contains-hashchange-dom-xss]]；JS 源码上下文注入见 [[web-generic-xss-javascript-context-injection]]。
- 正则过滤对象与真实执行对象不一致导致的绕过，另见 [[web-generic-xss-eval-blacklist-length-filter-bypass]]（运行时重建关键字）。

## 检测与防御

- 防御：不要用正则删除/替换 URL 参数来做安全判断；改用 `URLSearchParams` 解析后对参数名与值做严格白名单。
- 防御：禁止把 `decodeURIComponent` 后的 URL 参数拼进 `script src`、`location` 或回调；回调函数名仅允许 `^[A-Za-z_$][\w$]*$` 且校验字符长度与内容。
- 防御：开启 CSP（禁用内联脚本、限制 script-src），可阻断此类脚本 src 注入与 jQuery HTML 解析执行。
- 检测：URL/hash 中出现 U+2028/U+2029 原始字节（`E2 80 A8`/`E2 80 A9`）或 `%E2%80%A8`；路径参数中同时出现 `?callback=`、`$(name)`、`<img onerror` 等片段。
- 检测：审计前端所有 `replace(/.*\?/, ...)`、`replace(/.*[<>]/, ...)` 类过滤写法，确认是否被行终止符截断。
