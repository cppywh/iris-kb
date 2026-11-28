---
id: web-generic-xss-angularjs-ng-include-src-expression
title: AngularJS ng-include src 表达式注入：包含同源反射页面并借其参数触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: angularjs-ng-include-src-expression-injection
aliases:
- ng-include XSS
- AngularJS ng-include 表达式
- src='level1.php?name=...'
- 同源包含反射点
- AngularJS file include
tags:
- web
- xss
- angularjs
- ng-include
- client-side-template
- dom
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:40:48+08:00'
  notes: 本篇无本地图片（正文截图均为外链 CSDN 未下载，img 目录为空），按 content.md level15 核对：ng-include 当 include、script 不重执行、同源 SOP 限制、单引号包裹否则被解析成注释、payload /level15.php?src='level1.php?name=test<img src=1 onerror=alert(1)>' 与 DOM 输出均与卡内逐字一致。dedup 推荐 merge 仅命中自身 draft；angularjs-sandbox-escape（related 0.88）为 {{ }} 表达式沙箱逃逸不同 sink，iframe-srcdoc 等机制不同，保留。未验证点：原站截图不可本地核对，confidence medium 合理；靶场无组件版本，未设 affected_versions。
---

## 一句话结论

当 AngularJS 页面把用户可控值放进 `ng-include` 的 `src` 表达式时，Angular 会把该值作为表达式求值并加载同源 HTML；攻击者传入 `'level1.php?name=test<img src=1 onerror=alert(1)>'` 这类指向同源反射点的表达式，被包含页面里的 XSS payload 会作为子节点渲染并在目标源内执行。

## 原理

- **ng-include 的语义**：`ng-include` 指令把 `src` 属性的值当作 AngularJS 表达式求值，结果为 URL 时通过 XHR 拉取该 HTML 并作为当前元素的子节点插入。它类似服务端 `include`，但发生在浏览器端，受同源策略（SOP）约束——默认只能包含同一域名下的页面。
- **表达式注入**：若服务端把请求参数直接拼进 `src`（例如 `<span class="ng-include:'<input>'">` 或 `ng-include="'<input>'"`），用户输入就不再是 URL 字符串的一部分，而是表达式源码的一部分。攻击者可以用单引号闭合字符串，构造任意表达式。
- **借同源反射点执行**：单靠 ng-include 加载同源页面本身不会执行脚本（被包含页面的 `<script>` 在插入时不会重新执行），但可以包含一个带反射 XSS 的页面，把 payload 放在它的参数里（如 `level1.php?name=test<img src=1 onerror=alert(1)>`）；该页面返回的 HTML 含未转义的 `<img onerror>`，作为 ng-include 的内容插入 DOM 后图片加载失败即触发。
- **为什么需要单引号**：`src` 值需要作为 Angular 表达式中的字符串，用单引号包裹；不加引号可能被 Angular 解析成注释或其他表达式，导致不执行。
- **影响**：在目标源内执行任意 JS（等同反射型 XSS），可读取同源数据、发起带凭证请求；若后台页面存在该模式，可导致会话/CSRF token 窃取。

## 触发条件

- 页面启用 AngularJS（`ng-app`），并使用 `ng-include` 且 `src` 含用户可控输入。
- 存在同源的反射型 XSS 页面（或可控的 HTML 内容返回），且其内容会被 ng-include 加载渲染。
- 页面无严格 CSP（允许 inline event handler/外部脚本）。
- 攻击者可向该参数注入单引号与 HTML/URL 字符。

## 利用步骤

1. 确认页面为 AngularJS，定位 `ng-include`/`ng-src` 中由请求参数拼接的 `src`。
2. 找一个同源反射点：参数会原样进入 HTML 且可执行脚本（如 `<img src=1 onerror=...>`）。
3. 构造表达式：用单引号包裹同源反射 URL，把 XSS payload 放进其参数。
4. 请求页面，确认包含内容被插入 DOM 且 `onerror` 执行（弹窗/控制台）。
5. 若被 CSP 拦截，尝试不含 inline 事件的 payload 或利用同源可上传的 JS 文件。

## PoC

```text
/level15.php?src='level1.php?name=test<img src=1 onerror=alert(1)>'
```

页面渲染结果（原文）：

```html
<body><span class="ng-include:'level1.php?name=test<img src=1 onerror=alert(1)>'"></span></body>
```

同源反射点返回的内容（level1）包含未转义的 `<img src=1 onerror=alert(1)>`，被 ng-include 插入后触发。

## 变体与关联

- **变体**：`ng-src`/`ng-bind-html`/`$sce.trustAsHtml` 等 Angular 指令或服务把用户输入当 HTML/URL 处理；`{{ }}` 表达式注入可用沙箱逃逸（见关联卡）。
- **变体**：若同源反射点不存在，可包含一个可控内容的上传/日志/错误页；只要其 HTML 含可执行标记即可。
- **关联**：[[web-generic-xss-angularjs-sandbox-escape]]（AngularJS 表达式插值/沙箱逃逸，另一类 Angular XSS）、[[web-generic-xss-iframe-srcdoc-user-html]]（把用户 HTML 放进 iframe 的同类客户端包含思路）。
- **边界**：`ng-include` 跨域受 SOP 限制；被包含页面的 `<script>` 不会执行（需借事件属性/图片等）；严格 CSP、禁用 `unsafe-inline`、Angular 版本修复或 `src` 白名单会使该链失效。

## 检测与防御

- **防御**：不要把用户输入拼进 AngularJS 表达式；`ng-include` 的 src 使用固定白名单映射，禁止动态拼接。
- **加固**：启用严格 CSP（禁止 `unsafe-inline`、限制 script-src）；对同源反射点做输出编码（HTML 实体）；AngularJS 升级并启用 CSP 兼容模式。
- **检测**：请求参数含 `ng-include`/单引号/`<img onerror>` 等特征；页面源码中 `ng-include` 值出现用户输入；同源页面被异常包含；CSP 报告中的 inline script 违规。
