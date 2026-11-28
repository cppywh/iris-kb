---
id: web-generic-xss-dom-clobbering-document-getelementbyid-bypass
title: DOM Clobbering 覆盖 document.getElementById：让 if 判断抛错走 else 分支执行注入代码
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-document-method-bypass
aliases:
- 覆盖 document.getElementById
- name=getElementById
- document 命名属性劫持
- if 判断绕过
- DOM Clobbering 绕逻辑判断
tags:
- web
- xss
- dom-clobbering
- document
- named-property
- logic-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V801
  verified_at: '2026-11-15T04:48:12+08:00'
  notes: 已对照原文正文与图片核对；过滤串修正为单引号；覆盖 document.getElementById 原理经 Chrome 156 实测仍生效；PoC未实际执行
---

## 一句话结论

页面用 `var a = document.getElementById("px"); if (a) { 安全分支 } else { 危险分支 }` 做逻辑判断时，攻击者用注入的 `name="getElementById"` 图片元素覆盖 `document.getElementById` 这个内置方法，调用它抛 TypeError 导致 `a` 为 undefined、`if (a)` 为假，从而执行 else 分支里本不可达的注入代码。

## 原理

- HTML 规范允许文档中带 `id` 的元素和部分带 `name` 的元素（a/form/img/iframe/object/embed 等）暴露为 `document` 与 `window` 的命名属性。命名属性查找在对象「自有属性」缺失时生效，而 `getElementById` 是 `Document.prototype` 上的继承方法、不是自有属性，因此同名 img 的 `name` 会遮蔽该方法。
- 注入 `<img id="px" src="..." alt=""name="getElementById">` 后，`document.getElementById` 变成该 img 元素，不再是函数。
- 页面第一段脚本 `var a = document.getElementById("px")` 调用时抛 `TypeError: document.getElementById is not a function`，赋值未完成，变量提升使 `a` 保持 undefined。
- 后续 `if (a)` 对 undefined 为假，代码进入 else 分支——攻击者控制的第二个参数正输出在 else 的 JS 字符串里，闭合字符串即可执行任意 JS。
- 同理可覆盖 `document.querySelector`、`document.write` 等 prototype 方法，或借 `name`/`id` 覆盖任意被页面当函数/对象使用但未用 `const`/`let`/`var` 声明的名字。

## 触发条件

- 存在 HTML 注入点，允许注入 `name`（及 `id`）属性，且注入点位于调用 `document.getElementById` 的脚本之前（在同一 img 标签内注入 name 即可）。
- 页面把 `document.getElementById(...)` 的返回值用于真值判断，且危险代码位于 else 分支等「正常情况不可达」路径。
- 过滤器未拦截 `name`/`id` 属性（本例仅过滤 `><+*/&|'^%!?{}[]()`，双引号、反引号、分号、等号可用）。
- else 分支输出的 JS 字符串中可闭合引号（单双引号至少一种可用）或使用无括号调用（如模板字符串）。

## 利用步骤

1. 审计页面源码，找 `document.getElementById(...)` 结果参与 `if` 判断、且 else 分支含可控输出或危险代码的位置。
2. 确认调用前存在 HTML 注入点，能注入 `name="getElementById"` 且不会被属性转义或 DOMPurify 移除。
3. 在属性上下文构造 breakout：闭合 alt 并加 `name="getElementById"`，使方法被元素遮蔽。
4. 在 else 分支对应的参数中注入 JS，闭合字符串并执行（括号被过滤时用 `` alert`payload` `` 模板字符串调用）。
5. 页面加载后先抛 TypeError、随后 else 分支执行，完成 XSS。

## PoC

```text
?px1="name="getElementById&px2=";alert`2012.12.25`;"
```

渲染后关键结构：

```html
<img id="px" src="..." alt=""name="getElementById">
<script>var a = document.getElementById("px");</script>
<script>
if (a) { var bianliang_mingzi='...'; }
else   { var bianliang_mingzi='";alert`2012.12.25`;"'; }
a.src = bianliang_mingzi;
</script>
```

控制台报 `Uncaught TypeError: document.getElementById is not a function`，随后弹出 `2012.12.25`。

变体：else 分支改为 `";location=name;"`，配合 `<iframe name=javascript:alert("2020.12.25") src='...'>`，由 `location=name` 把 iframe 导航到 `javascript:` URL，同样在目标源执行。

## 变体与关联

- 与 `web-generic-xss-dom-clobbering-window-name-collision` 同属命名属性机制：该卡覆盖未声明的全局变量/配置，本卡覆盖 Document 的内置方法以破坏逻辑判断，触发点与 PoC 不同。
- 若页面先判断 id 是否存在（注入点位于 id 属性之前），也可尝试注入更早的同名 id 元素；本例把 id 放在标签最前，故只能转向覆盖方法。
- 可覆盖目标还包括 `document.querySelector`、`document.forms`、第三方库方法名等；覆盖后通常以「调用抛错 → 判断走 else / catch」达成逻辑翻转。
- 与其他 DOM Clobbering 卡（`web-generic-xss-dom-clobbering-window-globals-config-exfil`、`web-generic-xss-dompurify-parentnode-clobbering-depth-bypass`）组合时可作为绕过 sanitizer/配置的前置步骤。

## 检测与防御

- 不要依赖「正常时必为真」的分支：获取元素后显式判空（`if (!el)` 提前 return）并用严格类型检查；捕获调用异常，避免异常路径落入危险分支。
- 关键内置方法使用 `Document.prototype.getElementById.call(document, ...)` 或提前缓存引用，避免被命名属性遮蔽；变量一律 `const`/`let` 声明。
- HTML 净化使用 DOMPurify 并禁止 `id`/`name` 属性（`FORBID_ATTR: ['id','name','form']`），或对输出做属性白名单。
- 危险代码不要放在「正常不可达」的 else 分支中；配合 CSP（禁 `unsafe-inline`/`unsafe-eval`）降低即使逻辑被翻转后的执行影响。
