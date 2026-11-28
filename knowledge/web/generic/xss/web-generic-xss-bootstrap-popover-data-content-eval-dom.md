---
id: web-generic-xss-bootstrap-popover-data-content-eval-dom
title: Bootstrap popover 属性注入 DOM XSS：data-container/data-content 将载荷送入 jQuery html() 与 eval sink
type: scenario
domain: web
path: web/generic/xss
technique: bootstrap-popover-data-content-eval-dom-xss
aliases:
- Bootstrap popover XSS
- data-content XSS
- data-container 注入
- popover DOM XSS
- jQuery html eval XSS
- DOMPurify SAFE_FOR_JQUERY 绕过
tags:
- web
- xss
- dom-xss
- bootstrap
- popover
- dompurify
- jquery
- eval
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V769
  verified_at: '2026-11-14T17:19:36+08:00'
  notes: 已对照原文 Level 10 Keanu 核对：页面源码（number 取首个字符、DOMPurify.sanitize(name,{SAFE_FOR_JQUERY:true})、$('number#number').html(number)、eval($('number#number').html())、$('#keanu').popover('show')）与卡片数据流描述一致；payload ?number='&name=<button data-toggle=popover data-container=number id=keanu data-content="'-alert(1337)//"> 及 URL 编码变体与原文逐字一致；eval 闭合引号后 '-alert(1337) 执行、// 注释剩余 popover HTML 的机制成立，data-container=number 使 popover 插入 number 容器是读回前提。原文无本地图片（外链 csdn 未下载），0 图可读。原文未显式标注受影响版本，未设 versions。dedup recommendation=new，候选均 related（hash→jQuery html、DOMPurify 重解析等），非同链。未执行 payload。
---

## 一句话结论

当页面使用 Bootstrap popover（`$('#x').popover('show')`），并把用户输入经 DOMPurify 过滤后作为 HTML 输出，同时又存在 `$('number#number').html(number)` 与 `eval($('number#number').html())` 这类“取回元素 HTML 再执行”的 sink 时，攻击者可以注入带 `data-toggle=popover`、`data-container=<目标元素>`、`data-content="'-alert(1337)//"` 的按钮：popover 会把 `data-content` 的 HTML 插入目标容器，jQuery `.html()` 取回含攻击者片段的字符串，`eval` 在闭合引号后执行任意 JS。

## 原理

- **Bootstrap popover 的数据属性是 HTML 注入面**：`data-toggle=popover` 让 Bootstrap 把元素变成弹出层触发器；`data-container` 指定弹出层插入到哪个元素；`data-content` 的内容会被当作 HTML 插入该容器。DOMPurify 默认配置通常保留 `data-*` 属性与 `<button>` 标签，因此净化后的 name 仍可生成这个按钮。
- **两次使用同一元素**：页面先用 `$('number#number').html(number)` 把截断后的 number 参数（本文只取第一个字符 `'`）写入 `<number id="number">` 元素，随后 `eval($('number#number').html())` 把该元素的 HTML 当 JS 执行——这是一个把 DOM 内容引入 eval 的 sink。
- **闭合 eval 的引号上下文**：number 参数只取第一个字符，攻击者传 `'` 制造一个未闭合的单引号；name 参数中的 `data-content="'-alert(1337)//"` 在 popover 展示时被插入 number 容器，`.html()` 返回的字符串从 `'` 开始，后续 `'-alert(1337)//` 诱导 eval 先闭合字符串，再执行 `-alert(1337)`（负数表达式也会调用 alert），最后 `//` 注释掉 popover 带入的剩余 HTML/代码。
- **为什么 DOMPurify 没挡住**：DOMPurify 的职责是移除危险标签/属性，但 `data-*` 属性本身不是“危险属性”，而把它解释为 HTML 的是 Bootstrap 与后续的 jQuery/eval sink；这是“净化器与下游 sink 语义不一致”的典型问题（SAFE_FOR_JQUERY 模式也一样）。
- **为什么必须用 data-container**：默认 popover 会插到 body 末尾，`.html()` 读不到；指定 `data-container=number` 后弹出层被插入 number 元素内部，才会进入 `$('number#number').html()` 的读取范围。

## 触发条件

- 页面引入 Bootstrap（2/3/4 的 popover 数据属性 API）并会对用户可控元素调用 `.popover('show')` 或自动初始化 data-api。
- 用户输入经过 DOMPurify（包括 `SAFE_FOR_JQUERY`）过滤后仍能生成带 `data-toggle`/`data-container`/`data-content` 的元素；或模板本身允许这些属性。
- 页面存在从 DOM 取 HTML 再交给 `eval`、`Function`、`innerHTML`、jQuery `.html()` 等危险 sink 的逻辑。
- 输入长度/截断不阻止构造按钮（文章 number 只取首字符，仍可用 `'` 触发）。

## 利用步骤

1. 确认页面调用了 popover（搜索 `.popover(` 或 `data-toggle="popover"`），并找到 eval/`html()` 的 sink 和数据流。
2. 先传普通值观察 number/name 的输出位置与截断规则（例如 number 只取第一位）。
3. 构造按钮注入：`number='`（制造未闭合引号），name 为
   `<button data-toggle=popover data-container=number data-content="'-alert(1337)//">`
4. 触发 `popover('show')`（页面自动调用或点击触发器），让 data-content 插入 number 容器。
5. `$('number#number').html()` 返回含载荷的字符串，eval 执行并弹出 `alert(1337)`；随后替换为真实利用代码（读取 cookie、发起请求、加载外部脚本）。
6. 若特殊字符被 URL 编码过滤，使用编码后的等价 payload（保留 `data-*` 属性结构与引号闭合语义）。

## PoC

```text
# 原始 payload（number 制造引号，name 注入 popover 属性）
?number='&name=<button data-toggle=popover data-container=number id=keanu data-content="'-alert(1337)//">

# URL 编码变体
?number='&name=<button id%3D"keanu" data-toggle%3D"popover" data-container%3D"%23number" data-content%3D"'%3Balert(1)%3B%2F%2F">
```

## 变体与关联

- 其它 Bootstrap 组件（tooltip、collapse、carousel）也可能从 `data-content`/`data-target` 读取用户可控值并插入 DOM；核心是“数据属性被组件解释为 HTML”。
- 若 sink 是 `innerHTML` 而非 eval，`data-content` 可直接携带 `<img src=x onerror=...>`，无需引号闭合；见 `web-generic-xss-data-iframe-postmessage-innerhtml` 等 innerHTML sink 卡。
- DOMPurify 的绕过面：`SAFE_FOR_JQUERY` 只兼容旧 jQuery 解析差异，不阻止无害的 `data-*` 属性进入下游 gadget；其它净化器与 sink 语义错配见 `web-generic-xss-dompurify-textcontent-innerhtml-reparse`、`web-generic-xss-dompurify-parentnode-clobbering-depth-bypass`。
- jQuery `.html()` 直接接收 hash/查询参数造成 DOM XSS 的通用场景见 `web-generic-xss-hash-route-param-jquery-html-sink`；本卡是 popover 作为“二次注入到容器”的链路。

## 检测与防御

- **不要 eval DOM 内容**：把 `eval($('...').html())` 替换为结构化数据解析（`JSON.parse` + 字段校验），不要把 DOM 文本当代码。
- **净化器与 sink 一起设计**：DOMPurify 配置里显式禁止 `data-toggle`/`data-container`/`data-content` 等会被组件解释的属性（或对用户内容用 `textContent` 输出）；对 popover 内容使用 `sanitize` 后的独立配置。
- 升级 Bootstrap 到维护版本，避免旧版 data-api 的解析差异；对 popover 的 `container`/`content` 选项做白名单。
- CSP 禁用 `unsafe-eval`，即使 eval sink 存在也无法执行字符串；Trusted Types 可强制 innerHTML/html() 走净化策略。
- 代码审计关键字：`.popover(`、`data-content`、`data-container`、`eval($(`、`.html(` 的组合；运行时监控 CSP violation 与异常 eval 调用。
