---
id: web-generic-xss-jquery-dynamic-method-name-text-html-reparse
title: jQuery 动态方法名注入：URL 参数控制 $(sel)[x]($(sel)[y]())，text() 解码实体后 html() 重新解析触发 XSS（xsstest2）
type: scenario
domain: web
path: web/generic/xss
technique: jquery-dynamic-method-name-injection
aliases:
- xsstest2
- jQuery 方法名可控
- jQuery 方法调用注入
- text() html() 二次解析
- 实体编码解码后重解析 XSS
- DOM XSS 方法名注入
tags:
- xss
- dom-xss
- jquery
- method-injection
- mxss
- html-entity
- text-html
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V808
  verified_at: '2026-11-15T09:38:25+08:00'
  notes: 已对照原文与25张截图核对：xsstest2 源码、?html&text 弹窗、text() 解码实体与 html() 重解析均与原文一致；已修正读取方法表述（原文强调第二个参数必须为 text，html() 返回实体串不触发）并修正 ?text&html 报错的推断（截图报错不能归因于参数顺序）。dedup 仅 related；dup-scan 无涉及 pair；原文无版本信息。
---

## 一句话结论

页面用 URL 参数决定 jQuery 方法名执行 `$("#xx")[x]($("#xx")[y]())`：当 `x=html`、`y=text` 时，`text()` 会把元素里实体编码的 `&lt;img src=x onerror=alert(1)&gt;` 解码成 HTML 文本，`html()` 再把这段文本当 HTML 解析插入，`onerror` 触发执行——实体编码在这里只是“延迟解析”，不是真正的防御。

## 原理

- **source**：`var query = window.location.search.substring(1); var vars = query.split("&"); aa(vars[0], vars[1]);`，即 `?html&text` 会被拆成 `x="html"`、`y="text"`，两个值都来自 URL。
- **sink**：`function aa(x,y){ $("#xx")[x]($("#xx")[y]()); }`。`x`/`y` 不是数据而是方法名，直接以属性访问方式调用 jQuery 方法；攻击者因此能“选择”先读取再写入的操作。
- **为什么实体编码挡不住**：元素初始内容是 `&lt;img src=x onerror=alert(1)&gt;`，作为 HTML 只显示文本，安全；但 `$("#xx").text()` 返回的是经 HTML 实体解码后的字符串 `<img src=x onerror=alert(1)>`，随后 `$("#xx").html(...)` 把这个字符串当作 HTML 重新解析，创建出真正的 `<img>`，`src=x` 加载失败触发 `onerror`。
- **mXSS 本质**：一次解析后的“安全文本”在解码/序列化后再进入第二次 HTML 解析，解析上下文发生变化；只做一次实体编码而不跟踪后续 sink 的重解析，防御会失效。
- **可替换的方法对**：写入方（第一个方法）可用 `html`、`append`、`appendTo`、`insertBefore`、`constructor` 等任何会把字符串当 HTML 处理的方法；读取方（第二个方法）必须是能解码 HTML 实体、返回文本的方法，原文强调 `text()` 是必需项（表单控件的 `val()` 也返回解码后的值；`html()` 返回的仍是实体编码串，通常不触发）。本例 `?html&text` 是最短组合。
- **不是服务端问题**：整条链在浏览器端完成，hash/search 参数未必进入服务端日志，传统“看回显/抓响应”的测试方法容易错过。

## 触发条件

- 前端把 URL 参数（`location.search`/`hash` 拆分出的值）当作 jQuery 方法名/属性名，执行类似 `$(sel)[x]($(sel)[y]())` 的动态分发。
- 目标元素内存在“实体编码/转义后的 HTML”内容，且该内容包含可执行事件载荷（`<img onerror>`、`<svg onload>` 等），来源可以是存储型数据、页面模板或反射数据。
- 读取方法返回解码后的 HTML 文本（`text()`/`val()`），写入方法按 HTML 解析（`html()`/`append()` 等）。
- 无严格 CSP（内联事件处理器可执行）。

## 利用步骤

1. 查看前端源码，定位动态方法调用点及参数拆分方式（本例 `query.split("&")` 后取 `vars[0]`、`vars[1]`）。
2. 检查目标元素里预置的内容是如何编码的：若是 `&lt;img ...&gt;` 这类实体编码，记录解码后形态。
3. 在控制台验证读取语义：`$("#xx").html()` 得到实体串，`$("#xx").text()` 得到解码后的 `<img src=x onerror=alert(1)>`。
4. 构造 URL `?html&text`，页面执行 `$("#xx").html($("#xx").text())`，img 被创建并触发 `onerror`。
5. 真实场景中把载荷换成窃取 Cookie/发起请求的 JS，并把实体编码内容持久化到可存储的字段（存储型）或由其他接口反射进 DOM。

## PoC

```html
<script src="./jquery-3.4.1.min.js"></script>
<div style="display:none" id="xx">&lt;img src=x onerror=alert(1)&gt;</div>
<script>
var query = window.location.search.substring(1);
var vars = query.split("&");
if (vars) { aa(vars[0], vars[1]); }
function aa(x, y) {
  $("#xx")[x]($("#xx")[y]());
}
</script>
```

```text
# 访问：
http://target/xsstest2/?html&text
# 等效执行：
$("#xx").html($("#xx").text());
# text() 返回解码后的 <img src=x onerror=alert(1)>，html() 解析后弹窗
```

原文截图验证 `?html&text` 弹出 `alert(1)`；截图中另见 `$(...)[y] is not a function` 报错（第二个参数不是有效方法名或缺省时）。本库未复跑。

## 变体与关联

- **方法对变体**：`?html&val`（属性值用 `val()` 读）、`?append&text`、`?replaceWith&html` 等；写入方可换任何 HTML 解析类方法，读取方可换 `text`/`val`/`html`。
- **载荷变体**：`<svg onload>`、`<iframe srcdoc>`、`<details open ontoggle>` 等无需用户交互的标签均可放入实体编码内容。
- **编码链变体**：双重 HTML 编码、`decodeURIComponent` 后再 `html()`、`textContent` 后再 `innerHTML` 等“先解码再解析”链，本质上都是 mXSS 风险，参见 [[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]。
- **关联**：[[web-generic-xss-hash-route-param-jquery-html-sink]]（URL 参数直入 `html()` 的直链版本）；[[web-generic-xss-jquery-selector-contains-hashchange-dom-xss]]（jQuery 选择器字符串注入的另一路）；[[web-generic-xss-bootstrap-popover-data-content-eval-dom]]（属性数据流入 `html()`/eval 的组件场景）。
- **边界**：若元素内容未做实体编码而是纯文本（或读取方法不返回 HTML 文本、写入方法只做文本插入），则解码-重解析链不成立；动态方法名被白名单限制时也无法选择 `html`。

## 检测与防御

- **修复**：不要用外部输入作为方法名/属性名做动态分发；改为显式白名单（如只允许固定的一组操作）或直接写死调用。
- **防 mXSS**：不要用 `text()` 当作“净化”；任何“解码后写 HTML”的路径都要用 DOMPurify 等按 HTML 上下文净化，且净化后不要再做实体解码/重解析。
- **输出编码**：服务端对存储内容按上下文编码，并对“实体编码内容 + 前端解码重解析”的链路做专项审计。
- **CSP**：禁止内联事件处理器与 `unsafe-inline`，可显著降低此类 DOM XSS 的可执行性（但 `onerror` 等属性仍依赖 CSP 的 `script-src` 限制）。
- **检测**：前端代码搜索 `$(...)[参数](`、`[变量](` 形式的动态方法调用；访问日志中参数值为 `html`/`append`/`text`/`val` 等 jQuery 方法名的请求（如 `?html&text`）；页面元素中预置的实体编码危险标签。
