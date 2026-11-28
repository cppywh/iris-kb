---
id: web-generic-xss-svg-animation-blacklist-bypass
title: SVG 动画元素绕过标签/事件/href 黑名单：animateTransform onbegin 自动触发与 animate 动态写入 javascript href
type: scenario
domain: web
path: web/generic/xss
technique: svg-animation-blacklist-bypass
aliases:
- SVG animateTransform XSS
- SVG onbegin XSS
- animate attributeName href
- SVG 动画元素绕过
- 标签事件黑名单 fuzz
tags:
- xss
- filter-bypass
- svg
- animation
- waf-bypass
- html-parser
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V747
  verified_at: '2026-11-14T09:57:38+08:00'
  notes: 已对照原文与 img/01-61 核对：fuzz 结果 svg/animatetransform/image 与事件仅 onbegin 与截图一致，animateTransform onbegin 与 animate attributeName=href 两个 payload 与原文一致；dedup_review 成立（Roundcube 卡仅在变体提及 animate onbegin，custom-tag 卡机制不同）。未验证点：未在本机浏览器复现。全库惯例无 sources/source_url，原文无受影响版本。
---

## 一句话结论

当 WAF/黑名单只枚举常见 HTML 标签、事件处理器与静态 `href` 属性时，SVG 命名空间内的动画元素可完整绕过：`<svg><animatetransform onbegin=alert(1)>` 利用动画开始事件自动触发脚本；`<svg><a><animate attributeName="href" values="javascript:alert(1)">` 由动画在运行时把 `<a>` 的 href 写成 `javascript:` URL，点击文字即执行——全程不使用被过滤的 HTML 标签、on* 事件写法或静态 href 属性。

## 原理

- **黑名单与解析器的集合差异**：HTML 与 SVG 的标签/事件集合不同。过滤规则通常按 HTML 常见标签（div/img/script）与事件（onload/onerror/onclick）枚举，SVG 动画元素 `<animate>`、`<animateTransform>`、`<animateMotion>` 及其事件 `onbegin`/`onend`/`onrepeat` 常被遗漏；浏览器在 SVG 命名空间中会正常解析并执行这些事件。
- **onbegin 自动触发**：`<animateTransform>` 是 SVG 动画元素（用于旋转/变换），动画开始时触发 `onbegin`，无需用户交互——效果等价于 HTML 的 onload/onerror，但不在多数黑名单内。原文 fuzz 结果：可用标签为 svg / animatetransform / image 等，可用事件仅 `onbegin`（svg 标签本身没有该事件，必须组合 animateTransform）。
- **animate 动态写属性**：SVG `<animate attributeName="href" values="javascript:alert(1)">` 可对目标元素的任意属性做「动画」，并在运行期把 `href` 设置为 `values` 给定的值。防御方过滤的是注入内容里的静态 `href=` 字符串与 on* 事件；而这里的 `href` 由动画机制在 DOM 运行时写入，注入文本中没有 `href=` 字面，静态黑名单与正则都看不到，最终 `<a>` 变成可点击的 `javascript:` 链接。
- **fuzz 定位法**：把标签字典、事件字典分别放进 Burp Intruder 以 `?search=%3C%TAG%3E` 形式爆破，比较响应状态/长度差异（可用标签返回 200 且页面结构变化），再对选定标签爆破事件字典，交集即为可用组合。

## 触发条件

- 反射/存储点允许注入 HTML（尖括号/引号未编码或可逃逸）。
- 黑名单只覆盖常规 HTML 标签与事件，未做标签/事件白名单，也未覆盖 SVG 动画元素与 `attributeName`/`values` 属性。
- 无 CSP 或 CSP 允许内联事件处理器（onbegin 触发）与 `javascript:` URL。
- animate 版本需要受害者点击 SVG 文本链接。

## 利用步骤

1. 用 Burp Intruder 对 `search` 参数跑 HTML 标签字典，找返回 200 且响应有差异的标签（原文得到 svg、animatetransform、image 等）。
2. 对可用标签跑事件字典，得到放行事件（原文只有 onbegin）。
3. 组合自动触发 payload：

```text
search="><svg><animatetransform onbegin=alert(1)>
```

4. 若事件与 href 全被禁，改用动画写 href、诱导点击：

```html
<svg><a><animate attributeName="href" values="javascript:alert(1)"></animate><text x="20" y="20">Click me</text></a></svg>
```

5. 实战中把 `alert(1)` 换成读取 cookie/token 的外带代码。

## PoC

```text
POST /?search=%22%3E%3Csvg%3E%3Canimatetransform%20onbegin%3Dalert(1)%3E HTTP/1.1
```

```text
/search?search="><svg><a><animate attributeName="href" values="javascript:alert(1)"></animate><text x="20" y="20">Click me</text></a></svg>
```

## 变体与关联

- 全标签黑名单下的自定义标签 + onfocus + tabIndex 聚焦绕过见 `web-generic-xss-custom-tag-tabindex-anchor-onfocus-bypass`；本卡利用的是 SVG 命名空间自带的事件与动画属性，机制不同。
- scriptless 载体总表见 `web-generic-xss-scriptless-execution-vectors`。
- WAF 冷门事件 fuzz + 逗号表达式绕过见 `web-generic-xss-waf-cold-event-comma-operator-truncation`。
- 多类黑名单/编码绕过技巧见 `web-generic-xss-filter-bypass-encoding-obfuscation`。

## 检测与防御

- 采用标签/事件/属性白名单（allowlist）而不是黑名单；SVG 内容交给 DOMPurify 等成熟 sanitizer 处理并显式配置 SVG 配置文件（禁止 animate/animateTransform 或限制 attributeName）。
- CSP `script-src` 不含 `'unsafe-inline'` 可阻断内联 onbegin；对链接协议做白名单校验，禁止 `javascript:`。
- 测试层面：把 OWASP XSS cheat sheet 的 SVG/event 字典纳入回归;监控响应中出现 `<svg>`、`<animate`、`onbegin` 等特征。
