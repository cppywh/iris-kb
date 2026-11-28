---
id: web-generic-xss-jquery-selector-contains-hashchange-dom-xss
title: jQuery $() 选择器字符串注入：:contains() 参数内嵌 HTML 在 hashchange 时创建元素触发 DOM XSS
type: scenario
domain: web
path: web/generic/xss
technique: jquery-selector-contains-html-injection
aliases:
- jQuery 选择器 XSS
- :contains() XSS
- hashchange DOM XSS
- jQuery selector sink
- $() 解析 HTML
- jQuery 选择器字符串注入
tags:
- xss
- dom-xss
- jquery
- selector-injection
- hashchange
- sink
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V747
  verified_at: '2026-11-14T09:57:31+08:00'
  notes: 已对照原文与 img/01-61 核对：hashchange sink 与 payload 一致。本地 Chrome 157+jQuery 实测复验：1.8.2 下 :contains(<img onerror>) 与直接 $('<img>') 均弹窗（各两次），3.7.0 选择器写法不弹窗；正文已把机制从“Sizzle 解析 :contains 参数”修正为旧版 quickExpr 将含 <...> 的整串当 HTML 解析。未验证点：未在 lab 目标页端到端复现。全库惯例无 sources/source_url，原文无显式受影响版本。
---

## 一句话结论

页面把 `location.hash` 直接拼进 jQuery `$()` 的选择器字符串（如 `$('section.blog-list h2:contains(' + hash + ')')`）时，旧版 jQuery（lab 实测 1.8.2）会把 `:contains()` 参数中的 HTML 标记送入 HTML 解析路径创建元素，`<img src=x onerror=...>` 加载失败即执行任意 JS；配合 `hashchange` 事件与 iframe 二次导航，可在受害者打开页面时无交互触发。

## 原理

- **hashchange 时机**：URL 中 `#` 及其后部分（fragment）变化时触发 `hashchange`；页面首次以带 hash 的 URL 加载时不一定触发，因此投递链通常先打开无 hash 的页面，再追加 hash 触发事件。
- **sink 代码形态**：`$(window).on('hashchange', function(){ var post = $('section.blog-list h2:contains(' + decodeURIComponent(window.location.hash.slice(1)) + ')'); if (post) post.get(0).scrollIntoView(); });`。hash 内容经 URL 解码后进入选择器字符串的 `:contains()` 参数位置。
- **为什么 HTML 会执行**：jQuery 1.8.2 的 `init` 用旧版 `quickExpr`（`/^(?:[^#<]*(<[\w\W]+>)[^>]*$|#([\w\-]*)$)/`）判断字符串是否含 HTML：只要字符串里有 `<...>` 片段（`#`、`<` 之前允许任意文本），整个选择器串就被当作 HTML，`jQuery.parseHTML` 用捕获到的 `<img ...>` 片段创建游离元素——这一步发生在 Sizzle 解析选择器之前，不是 Sizzle 对 `:contains()` 参数的解释行为。img 设置 `src=x` 后加载失败触发 onerror；img 即使未插入文档也会发起加载并触发 onerror，因此不需要参数被真正「选中」。jQuery 3.x 的 `rquickExpr` 要求字符串以可选空白 + `<` 开头，同一拼接串不再命中 HTML 路径、进入 Sizzle，`:contains()` 参数只作为纯文本匹配，不创建元素——这就是 1.8.2 复现、3.7.0 不复现的原因。
- **实测验证**：本地用 Chrome 157 + jQuery 1.8.2 复测，`$('section.blog-list h2:contains(<img src=x onerror=alert(1)>)')`、参数加引号的 `:contains("<img ...>")` 以及直接 `$('<img src=x onerror=alert(1)>')` 三种写法均弹窗（每个 payload 的 onerror 触发两次）；同一 payload 在 jQuery 3.7.0 下选择器写法不再弹窗（直接 `$('<img ...>')` 仍执行一次，因为以 `<` 开头的字符串仍走现代 HTML 构建路径），说明差别在旧版选择器串的 HTML 判定，而非浏览器特性。
- **作者定位过程**：逐步删减 JS 只保留该选择器行仍弹窗，再把参数固定为 `$('<img src=x onerror=alert(1)>')` 确认是 jQuery 对 HTML 字符串的解析导致执行。

## 触发条件

- 前端使用受影响的旧版 jQuery（lab 为 1.8.2；3.7.0 实测不复现），并把 `location.hash`/`search` 等不可信来源拼接进 `$()` 选择器字符串。
- 页面加载了劫持 hashchange 的处理代码，或目标代码在初始加载时就会用 hash 构造选择器。
- 无 CSP 限制内联事件处理器（`onerror=` 受 `script-src` 约束），或 CSP 允许 `unsafe-inline`。
- 攻击者能诱导受害者访问构造的 URL / 嵌入 iframe 的页面。

## 利用步骤

1. 审查前端 JS，搜索 `$(` 中拼接 `location.hash`/`location.search`/`decodeURIComponent` 的位置，确认参数可控且页面无 CSP。
2. 在浏览器控制台用 `$('section.blog-list h2:contains(<img src=x onerror=alert(1)>)')` 验证是否弹窗；不弹则确认 jQuery 版本或引号处理差异。
3. 构造投递页面：先加载不带 payload 的页面，再由 `onload` 追加 hash 触发 hashchange：

```html
<iframe src="https://TARGET/" onload="this.src+='#<img src=x onerror=print()>'"></iframe>
```

4. 受害者打开攻击者页面即触发；把 `print()` 换成读取 cookie/localStorage 的外带代码即可进一步利用。

## PoC

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/#" onload="this.src+='<img src=x onerror=print()>'"></iframe>
```

等价验证（浏览器控制台，jQuery 1.8.2 环境）：

```js
$('section.blog-list h2:contains(<img src=x onerror=alert(1)>)');
```

## 变体与关联

- 与 `web-generic-xss-hash-route-param-jquery-html-sink` 的区别：那张卡的 sink 是 `.html()` 显式 HTML 渲染；本卡是 `$()` 选择器字符串本身被 jQuery 解析出元素，不需要 `.html()`。
- hash 来源的 DOM XSS 通用模式（hash 进入 setTimeout/eval/sink）见 `web-generic-xss-dom-hash-settimeout-debug-construction`。
- 若目标只过滤脚本标签，jQuery 解析出的 `<img onerror>` 属于 scriptless 载体，见 `web-generic-xss-scriptless-execution-vectors`。

## 检测与防御

- 升级 jQuery 到 1.9+（1.9 起 `rquickExpr` 仅把以 `<` 开头的字符串当 HTML，凭旧 `quickExpr` 命中选择器的路径消失；lab 实测 3.7.0 不复现），并避免把任何不可信数据拼进 `$()`/Sizzle 选择器——`$()` 只应接收代码内常量选择器，动态值改用 `.filter()` 或属性比较。
- CSP 使用无 `unsafe-inline` 的 `script-src` 阻断内联事件处理器，可显著抬高利用门槛。
- 代码审计规则：搜索 `$(.*\+.*location\.(hash|search)|$(.*\+.*decodeURIComponent` 形式的选择器拼接。
- 监控/测试层面：DOM XSS 扫描器（如 Burp DOM Invader）对 hash 源与 selector sink 组合做回放验证。
