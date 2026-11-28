---
id: web-generic-xss-opener-location-javascript-uri-timing-bypass
title: 'opener.location 的时序同源化绕过：先让 opener 跳到目标源，再回写 javascript: URL 触发 XSS'
type: scenario
domain: web
path: web/generic/xss
technique: opener-location-javascript-uri-timing-bypass
aliases:
- opener.location.href XSS
- window.open 时序竞争
- 弹窗 opener 同源化
- returnurl javascript 伪协议
- opener 跨域绕过
tags:
- web
- xss
- dom-xss
- javascript-uri
- window-open
- opener
- same-origin
- popup
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V804
  verified_at: '2026-11-15T06:04:32+08:00'
  notes: '已对照原文全文与 14 张图片核对：xsstest14 源码 parwin_goto 读取 opener 地址 returnurl 并 decode 后赋值 window.opener.location.href；直接访问报 opener 为 null、攻击者页打开后跨域 frame 报错、全屏 button 用户手势触发 window.open+location 同协议跳转、alert(14) 弹窗截图，均与卡片一致；xsstest13（7 字符长度限制+CSP default-src self）原文未打通，跳过不立卡的处理正确。未验证点：卡片 PoC 把 alert(14) 泛化为 alert(document.domain)；现代浏览器对脚本发起的 javascript: 导航存在版本差异，confidence=medium 已在边界标注；frontmatter 无 sources/source_url；未复跑 PoC。'
---

## 一句话结论

当目标页面的脚本以 opener 为跳转媒介（读取 opener 地址中的 returnurl 参数并赋给 `window.opener.location.href`）时，直接访问会因 opener 为 null 而报错，从攻击者页面打开又会因跨域被浏览器拦截；攻击者可以让弹窗先打开目标页、同时把自己的页面立即导航到目标域名，利用窗口创建/渲染慢于父页 location 跳转的时间差，让弹窗脚本运行时 opener 已与目标同源，从而把 `javascript:` URL 写进目标源执行，构成 XSS。

## 原理

- **opener 的语义**：只有被另一个窗口打开（`window.open`、`target=_blank` 链接等）的窗口才有 `opener` 引用；直接访问页面时 `opener` 为 null。因此形如「弹窗页读取 opener 参数再导航 opener」的页面逻辑，直接构造 `?returnurl=javascript:alert(1)` 会在 `opener.location` 处抛 `Cannot read property 'location' of null`。
- **跨域同源策略**：从攻击者页面 `window.open` 目标弹窗后，弹窗脚本访问 `opener.location.href` 会触发跨域检查。若攻击者页面与目标不同源，读取与赋值都被拦截（`Blocked a frame with origin ... from accessing a cross-origin frame`），所以单纯「攻击者页 → 打开目标弹窗」还不够。
- **目标侧的导航 gadget**：示例页面在加载时执行 `parwin_goto()`：若 opener 的 URL 含 `returnurl` 参数，就取出该值做 URL 解码后赋给 `window.opener.location.href`；否则刷新 opener 并关闭自身。这个赋值发生在弹窗的 JS 上下文里，但作用对象是 opener 的窗口，因此浏览器按弹窗与 opener 是否同源来放行。
- **时序同源化**：`window.open` 返回时新窗口只是开始创建，窗口创建、渲染、脚本执行的链路明显慢于父页对自身 `location` 的赋值与导航提交。攻击者在同一个点击处理函数里先 `window.open(目标页)`，紧接着 `location=目标页?returnurl=javascript:...`，等弹窗脚本执行时，opener（原攻击者页）已经位于目标源，跨域检查通过，弹窗便能合法地把 `javascript:` URL 写到 opener 上；该伪协议在 opener 的文档上下文（目标源）中求值，实现目标源 XSS。
- **用户手势与协议一致性**：浏览器会拦截无用户操作触发的 `window.open`（防广告弹窗），所以 payload 要把整个页面做成可点击按钮，在 click 事件里执行；`window.open` 与 `location` 必须使用相同协议（同为 https 或同为 http），否则协议不同仍算跨域，示例中曾因 http/https 混用失败。

## 触发条件

- 目标站存在「弹窗返回页」类逻辑：从 `opener.location`（或 opener 地址参数）取值并赋给 `opener.location.href`、`opener.location` 等导航 sink，且未做协议白名单。
- 攻击者能让受害者在同一浏览器中打开自己控制的 HTML 并点击一次（获得用户手势以通过弹窗拦截）。
- 攻击者页面与目标页使用相同协议；目标页允许被 `window.open` 打开。
- 目标浏览器允许脚本赋值 `javascript:` URL 触发导航执行（实现随浏览器版本与安全策略而异，需在目标浏览器实测）。

## 利用步骤

1. 阅读目标弹窗页源码，确认存在读取 opener 参数并导航 opener 的逻辑；直接访问带 `?returnurl=javascript:alert(1)` 验证是否因 opener 为 null 失败。
2. 从攻击者页面 `window.open` 目标页验证跨域错误，确认必须做同源化处理。
3. 构造攻击 HTML：全屏按钮，onclick 中先 `window.open("https://target/vuln/")`，紧接着 `location="https://target/vuln/?returnurl=javascript:alert(document.domain)"`；两个 URL 使用同一 https 协议。
4. 把 HTML 挂到 https 站点（或本地文件按目标协议访问），诱导受害者打开并点击页面任意位置。
5. 弹窗脚本执行时 opener 已在目标源，`javascript:` 载荷在目标源执行（示例弹窗显示 alert）；把 alert 替换为读取 Cookie、发起同源请求或组合其他利用的代码。

## PoC

```html
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<script>
function open_win() {
  window.open("https://target/vuln/");  // 弹窗，此时 opener 是当前页
  location = "https://target/vuln/?returnurl=javascript:alert(document.domain)";
}
</script>
</head>
<body>
<input type="button" value="click" onclick="open_win()"
       style="width:2000px;height:1000px;background:#fff;border:none">
</body>
</html>
```

```text
前提：目标弹窗页会把 opener 地址中的 returnurl 值 URL 解码后赋给 window.opener.location.href；
弹窗与父页同源后，javascript: 载荷在父页（目标源）上下文中执行。
```

## 变体与关联

- 变体：把 `window.open` 换成 `target=_blank` 链接打开目标页，再立即 `location=` 导航自身，同样形成 opener 同源化时序；成败取决于导航提交与弹窗脚本执行的先后。
- 变体：目标 gadget 读取的是 `document.referrer`、`window.name` 或 postMessage 中的跳转地址时，可结合对应载体替换 opener 地址来源。
- 关联：[[web-generic-xss-dom-js-scheme-navigation-sink]]（查询参数直接流入 location.href/form.action 的 javascript: 伪协议 XSS，无 opener 环节）、[[web-generic-xss-data-iframe-postmessage-innerhtml]]（iframe/postMessage 载体）。
- 边界：现代浏览器可能限制脚本发起的 `javascript:` 顶层导航或加强弹窗策略；时序依赖具体浏览器调度，若弹窗脚本先于父页导航提交执行则跨域报错失败。CSP 限制内联脚本时 `javascript:` 导航的执行同样受限。

## 检测与防御

- 防御：弹窗返回/关闭页不要从 `opener.location` 读取跳转目标；需要跨窗口传递数据时用 `postMessage` 并严格校验 `event.origin` 与消息结构，导航前做 http/https 协议白名单，拒绝 `javascript:`、`data:` 等伪协议。
- 防御：严格 CSP（nonce/hash，禁止 unsafe-inline）可阻断 `javascript:` 伪协议的内联执行；避免把用户可控值直接赋给任何 `location` sink。
- 检测：前端代码审计关注 `opener.location`、`window.opener` 与查询参数到导航 sink 的数据流；浏览器侧可对脚本发起的 `javascript:` 导航做告警/拦截测试。
- 认识边界：该链依赖受害者点击与特定弹窗页逻辑，属定向利用；防御应落在协议校验与同源通信规范上，而不是依赖跨域报错。
