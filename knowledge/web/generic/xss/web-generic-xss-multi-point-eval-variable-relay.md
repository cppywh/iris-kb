---
id: web-generic-xss-multi-point-eval-variable-relay
title: 多点输出与逐点长度限制下的 eval 二次中转：用页面 JS 变量和元素 alt 属性拼载荷
type: scenario
domain: web
path: web/generic/xss
technique: xss-multi-point-eval-attribute-relay
aliases:
- eval 中转
- 两次 eval
- id.属性引用
- t.alt 取值
- 多参数组合 XSS
- 逐点长度限制绕过
tags:
- web
- xss
- javascript
- eval
- length-limit
- attribute-breakout
- multi-parameter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V801
  verified_at: '2026-11-15T04:48:06+08:00'
  notes: 已对照原文正文与图片核对；修正过滤串为单引号，修正 eval(px202012) 长度说明（14字符可放入单点，前缀 "onload=" 后共23字符才超限）；PoC未实际执行
---

## 一句话结论

当同一个功能把多个参数分别输出到图片 alt 属性和内联 JS 变量、且每个属性输出点单独限制约 20 字符时，不必在一个参数里塞下完整 payload：用可控的 in-page JS 变量存主代码，再用一个 id 属性给元素命名、让另一个注入点的 `onload` 通过 `t.alt` 属性读到中转表达式，两层 `eval` 依次求值即可执行任意 JS。

## 原理

- 长度限制按参数/输出点独立计算，但页面把所有输出点拼进同一个 DOM 与 JS 作用域；利用点之间可以互相引用，合起来突破单点限制。
- 第一处输出进入 `var px202012='<px>'`，把主载荷 `alert(12345)` 存进名为 px202012 的 JS 变量。真实环境变量名往往更长；本例中 `eval(px202012)` 本身（14 字符）尚能放进 20 字符，但触发点还要在前面拼 `"onload="`，`"onload="eval(px202012)` 共 23 字符会超出限制，因此需要经属性中转缩短。
- 第二处输出在 `<img alt="<px1>">`：注入 `eval(px202012)"id="t`，让图片 alt 属性值本身成为字符串 `eval(px202012)`，同时给元素加 `id="t"`；带 id 的元素会成为同名全局变量 `t`，`t.alt` 即读出该字符串。
- 第三处输出在另一 `<img alt="<px2>">`：注入 `"onload="eval(t.alt)` 从 alt 属性逃逸定义 onload 处理器；图片加载时执行 `eval(t.alt)`，也即 `eval('eval(px202012)')`，内层再执行变量里的 `alert(12345)`。
- 二次 eval 的意义：第一次 eval 求值的是「从元素属性取回的中转表达式」，第二次才执行真正的业务载荷；每一段都能塞进 20 字符限制。属性引用（`t.alt`）替代了直接写长变量名，缩短第二段长度。

## 触发条件

- 同一页面存在多个反射点，且参数分别进入属性值与 JS 字符串上下文，各点有独立长度限制。
- 允许双引号与 `=`，过滤集阻止直接写完整 `onload` 处理器或长变量名（本例过滤 `><+*/&|'^%!?` 等，尖括号不可用，无法新建标签）。
- 页面存在可控的 in-page JS 变量（由另一个参数赋值）以及可被 onload 触发的图片等元素。

## 利用步骤

1. 枚举所有输出点及其上下文与长度限制，找一个能存任意字符串的 JS 变量（本例 `var px202012='<px>'`）。
2. 在变量输出点放主载荷（如 `alert(12345)`）。
3. 在属性输出点 A 构造中转：`eval(px202012)"id="t`（alt 值成为中转表达式，同时 id=t 供引用）。
4. 在属性输出点 B 构造触发：`"onload="eval(t.alt)`（闭合 alt、定义 onload，加载时二次 eval）。
5. 三个参数一起发送，图片加载即执行；把 `alert(12345)` 替换为读取 cookie/发起请求的代码。

## PoC

```text
?px=alert(12345)&px1=eval(px202012)"id="t&px2="onload="eval(t.alt)
```

页面渲染后的关键结构：

```html
<img src="..." alt="eval(px202012)"id="t">
<img src="..." alt=""onload="eval(t.alt)">
<script>var px202012='alert(12345)';</script>
```

变体（改写 eval 名字、依赖图片加载顺序）：`px=alert(12345)&px1="onload="w=eval&px2="onload="w(px202012)`。

## 变体与关联

- 通过 id 元素名 + 属性（`t.alt`）取字符串，思路与 DOM Clobbering 的命名属性同源，但这里只做取值中转，不改变变量类型。
- 若其中一点能注入新标签（富文本/直接拼接 HTML），可用闭合引号把两个 img 标签合并成一段属性，直接在第一个标签上挂 `onload`（本例模拟环境中可行，真实 DOM 写入环境不成立）。
- 与 `web-generic-xss-iframe-name-eval-name-length-limit` 同属长度限制只约束注入点的绕过思路；与 `web-generic-xss-eval-blacklist-length-filter-bypass` 区别在于本卡依靠多点输出协作而非关键字重构。

## 检测与防御

- 长度限制不能按输出点独立评估：对所有输出点做统一上下文编码（属性用实体编码、JS 用 `json_encode`/`JSON.stringify`），确保任一参数都无法改变语法结构。
- 移除内联事件处理器（onload 等），使用 addEventListener 与 CSP（禁 `unsafe-inline`；`unsafe-eval` 一并禁用）。
- 审查同一业务中同一参数的多个输出位置，避免「一处过滤严、另一处宽松」被组合利用。
