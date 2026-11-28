---
id: web-generic-xss-canonical-link-accesskey-onclick
title: canonical link 标签注入 accesskey+onclick：快捷键激活 <link> 触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: canonical-link-accesskey-onclick-xss
aliases:
- 规范链接标签 XSS
- link accesskey XSS
- accesskey onclick 注入
- ALT+SHIFT+X XSS
- canonical link 标签注入
tags:
- xss
- reflected-xss
- accesskey
- link-tag
- html-attribute
- user-interaction
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V747
  verified_at: '2026-11-14T09:57:39+08:00'
  notes: 已对照原文与 img/01-61 核对：payload 'accesskey='x'onclick='alert(1)、rel=canonical 属性保留约束、Windows ALT+SHIFT+X / macOS CTRL+ALT+X / Linux ALT+X 触发键位与原文及 lab Solved 截图一致；dedup 无同链。未验证点：未实际按快捷键复现。全库惯例无 sources/source_url，原文无受影响版本。
---

## 一句话结论

当用户输入被反射进 `<link rel="canonical" href='...'>` 的引号内属性值时，闭合引号并追加 `accesskey='x' onclick='alert(1)'`，可把 `<link>` 变成带快捷键的元素：受害者按浏览器对应的 accesskey 组合键（Windows `ALT+SHIFT+X`、Mac `CTRL+ALT+X`、Linux `ALT+X`）时浏览器激活该元素并派发 click 事件，执行 `onclick` 中的脚本。

## 原理

- **输出上下文**：页面 head 中输出 `<link rel="canonical" href='https://target/...?param=输入'>`（或双引号版本），输入未做引号编码，攻击者用单引号闭合 href 后即可在当前 `<link>` 标签内追加任意属性。
- **accesskey 的作用**：HTML 全局属性 `accesskey` 为元素绑定键盘快捷键；浏览器收到该组合键时聚焦/激活对应元素，并对其派发 `click` 事件。`<link>` 虽然是 void 元素（无可见内容），仍作为元素参与该机制，因此 `onclick` 事件处理器会被触发。
- **onclick 内联事件**：事件处理器属性属于内联脚本，在无 CSP 限制时可执行任意 JS；`alert(1)` 仅作验证，可替换为读取 cookie/token 的外带代码。
- **约束**：`rel="canonical"` 属性必须保留——注入不能破坏原 link 标签的既有属性，否则浏览器可能按其他 link 关系处理或不激活；三个属性（accesskey、onclick、以及原 rel/href 结构）缺一不可。触发依赖用户按下快捷键，属需要社会工程的低危场景。

## 触发条件

- 反射点位于 `<link ... href='...'>` 的属性值内，单引号（或对应引号）未编码、可闭合。
- 页面 head 中注入的 link 未被后续过滤/清洗移除。
- 无 CSP 禁止内联事件处理器（`script-src` 不含 `unsafe-inline` 时 onclick 被拦）。
- 攻击者能让受害者按快捷键（钓鱼话术、诱导操作）。

## 利用步骤

1. 提交 `'accesskey='x'onclick='alert(1)`，检查响应 HTML：link 标签被扩展为 `href='...' accesskey='x' onclick='alert(1)'`。
2. 在目标页面按对应组合键（Windows `ALT+SHIFT+X`、Mac `CTRL+ALT+X`、Linux `ALT+X`）验证弹窗。
3. 实战中把 alert 换成外带代码，并配合诱导性页面提示用户按快捷键。

## PoC

```text
'accesskey='x'onclick='alert(1)
```

渲染结果：

```html
<link rel="canonical" href='https://target/?x=' accesskey='x' onclick='alert(1)'>
```

## 变体与关联

- accesskey 也可用于其他可聚焦元素（`<a>`、`<button>`、自定义标签）配合 onfocus/onclick；自定义标签 + 锚点自动聚焦的免交互变体见 `web-generic-xss-custom-tag-tabindex-anchor-onfocus-bypass`。
- 属性值引号逃逸类注入手法参见 `web-generic-xss-lylme-apply-icon-attribute-breakout` 与 `web-generic-xss-blacklist-attr-breakout-onmouseover-dom-exfil`。
- 需要用户交互的事件触发思路与 clickjacking/UI 诱导可组合使用。

## 检测与防御

- 对输出到属性上下文的用户输入做完整 HTML 实体编码（单/双引号、尖括号、等号都必须编码），阻断属性追加。
- 对 `<link>`/head 内反射做白名单校验（canonical URL 必须是合法绝对 URL，禁止附加其他属性）。
- CSP `script-src` 不含 `'unsafe-inline'` 可直接使 onclick 失效；对 accesskey 等全局属性可做输出过滤。
- 测试关注点：所有反射进 head/link 的参数都应视为属性注入面，即使页面无可见回显。
