---
id: web-generic-xss-dom-js-scheme-navigation-sink
title: 'DOM XSS：查询参数流入 location.href/form.action 未校验 scheme 导致 javascript: 伪协议执行'
type: scenario
domain: web
path: web/generic/xss
technique: dom-js-scheme-navigation-sink
aliases:
- javascript 伪协议 DOM XSS
- 前端重定向 XSS
- jumpUrl XSS
- form action javascript 协议
- location.href javascript 注入
- 自动提交表单 XSS
tags:
- xss
- dom-xss
- javascript-uri
- open-redirect
- location-href
- form-action
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V757
  verified_at: '2026-11-14T13:41:49+08:00'
  notes: 已对照原文与 img/01-19 核对：level4 源码（getQueryVariable→jumpUrl→time==0 时 location.href=jumpUrl）与图11-12 的 ?jumpUrl=javascript:alert(1) 过关一致；level5 源码（autosubmit 存在则 autoForm.action=action 后 submit）与图13-15 的 ?autosubmit=1&action=javascript:alert(1) 一致；level6 图18 确认为 AngularJS 1.4.6。level2/3 归并 web-generic-xss-javascript-context-injection（单引号字符串闭合）与 scriptless 载体的理由成立；level6 的 charAt 覆写+$eval 变体归并 web-generic-xss-angularjs-sandbox-escape 成立。原文为 CTF 题、未标注受影响版本，不设 affected_versions；dedup 无同链（本人为 draft 自身，其余 related）；frontmatter 无 sources/source_url。未验证点：未在本地复跑两关 PoC。
---

## 一句话结论

当页面 JavaScript 从查询字符串读取「跳转地址/表单 action」等 URL 值并直接赋给 `location.href` 或 `form.action`，且未做协议白名单校验时，攻击者用 `?jumpUrl=javascript:alert(1)` 或 `?autosubmit=1&action=javascript:alert(1)` 即可让浏览器在页面自身源上下文中执行任意 JS，构成无需服务端反射的 DOM XSS。

## 原理

- **数据流全部在客户端**：`getQueryVariable(name)` 类函数直接解析 `window.location.search`，按 `&`/`=` 切分后原样返回 `pair[1]`；该值未经任何 scheme 校验就作为导航目标使用，恶意路径不经过服务端，服务端输出编码/SQL 注入类过滤不适用。
- **`location.href = value` sink**：浏览器对接收到 `javascript:` URI 的导航赋值会在当前文档上下文中求值执行（伪协议不是网络请求，而是把后续内容当作脚本交给当前页面）。原文 level4 的倒计时跳转函数在 `time == 0` 时执行 `location.href = jumpUrl`，而 `jumpUrl` 来自 `?jumpUrl=`，因此 `?jumpUrl=javascript:alert(1)` 在倒计时结束后弹出 alert。
- **`form.action = value` + `submit()` sink**：表单提交目标同样接受 URL；把 `action` 设为 `javascript:` URI 后 `autoForm.submit()` 会让浏览器执行该脚本（等价于用表单触发一次 javascript: 导航）。原文 level5 在存在 `?autosubmit=` 参数时进入自动提交分支，`?autosubmit=1&action=javascript:alert(1)` 即触发。
- **为什么算 XSS 而非仅开放重定向**：`javascript:` 伪协议把「跳转目标」变成「代码」，且执行上下文与站点同源，可读取 DOM/Cookie（非 HttpOnly）、发起同源请求；只要跳转协议白名单缺失，开放重定向类 sink 就升级为 XSS。
- **触发节奏差异**：level4 等待倒计时（10 秒）后自动执行；level5 依赖 `autosubmit` 参数存在即自动提交，两者都无需额外用户交互（受害者打开链接即可）。

## 触发条件

- 前端代码把来自 `location.search`/`location.hash` 等可控输入的 URL 值赋给 `location.href`、`location.assign`、`window.open`、`form.action`、`iframe.src` 等导航 sink。
- 未对 URL 做协议白名单（只允许 `http:`/`https:`/相对路径），或仅做子串黑名单。
- 受害者访问攻击者构造的链接；页面无 CSP 或 CSP 未阻止 `javascript:` 导航（`script-src` 无 `unsafe-inline` 时通常会被拦截，可作为检测点）。
- level5 形态还要求页面存在「条件满足即自动 submit」的逻辑（如 `autosubmit` 开关）。

## 利用步骤

1. 审阅页面内联/外部 JS，定位读取查询参数的函数与使用该值的导航 sink（`location.href`、`form.action`、`window.open` 等）。
2. 确认参数解析细节：分隔符、参数名匹配方式（`pair[0] == variable`）、缺省分支（false 时回退 `location.href`）。
3. 构造 `javascript:` 伪协议 payload 作为参数值并访问：
   - 重定向型：`/level4?jumpUrl=javascript:alert(1)`；
   - 自动表单型：`/level5?autosubmit=1&action=javascript:alert(1)`。
4. 等待/触发导航，确认脚本在页面源上下文执行（alert 或读取 `document.domain`）。
5. 若 `javascript` 关键字被前端过滤，尝试大小写、HTML 实体（在 HTML 属性场景）、URL 编码或 `java\tscript:` 等浏览器可解析变体；若遇到 CSP，检查 `script-src`/`unsafe-inline` 限制。

## PoC

```text
# level4：倒计时跳转，jumpUrl 直接赋给 location.href
http://target/level4?jumpUrl=javascript:alert(1)

# 页面逻辑（还原）
var jumpUrl = getQueryVariable('jumpUrl') == false ? location.href : getQueryVariable('jumpUrl');
function jump(time) {
  if (time == 0) { location.href = jumpUrl; }
  ...
}

# level5：自动提交表单，action 直接赋给 form.action 后 submit
http://target/level5?autosubmit=1&action=javascript:alert(1)

# 页面逻辑（还原）
if (getQueryVariable('autosubmit') !== false) {
  autoForm.action = (getQueryVariable('action') == false) ? location.href : getQueryVariable('action');
  autoForm.submit();
}
```

两关均在题目环境实际弹出 alert（倒计时结束时与自动提交时），证明导航 sink 执行了 `javascript:` 代码。

## 变体与关联

- **sink 变体**：`location.assign(value)`、`location.replace(value)`、`window.open(value)`、`document.location = value`、`form.action` 后 `submit()`、`iframe.src`/`object.data`；也有页面把参数写入 `<a href>` 后由用户点击，属 HTML 属性侧（见 `[[web-generic-xss-scriptless-execution-vectors]]`）。
- **参数来源变体**：`location.search`、`location.hash`、`sessionStorage`/`localStorage`、`postMessage` 数据；同一 sink 换来源不影响原理。
- **编码绕过变体**：过滤器若只匹配明文 `javascript:`，可尝试 `jaVasCript:`、`java\tscript:`（浏览器 URL 解析会去除制表/换行）、双重 URL 编码（取决于解码层数）；在字符串值进入 `location.href` 前若无再次解码则编码不一定生效，需实测。
- **关联**：`[[web-generic-xss-javascript-url-char-filter-throw-onerror-tostring]]`（javascript: URL 内字符过滤的绕过构造）、`[[ctf-web-bot-report-javascript-scheme-xss-exfil]]`（服务端把用户 URL 交给无头浏览器时未校验 scheme 的同类根因）。
- **与开放重定向的关系**：仅允许 http(s) 的跳转参数仍是开放重定向，只是不升级为 XSS；修复时两者应一并做协议白名单。

## 检测与防御

- 检测：审计前端代码中 `location.search` 等可控源到 `location.href`/`form.action`/`window.open` 的数据流；请求参数出现 `javascript:`（及大小写/编码变体）并伴随跳转参数名（jumpUrl、redirect、action 等）；CSP 报告 `javascript:` 导航被拦截的事件。
- 防御：使用 `new URL(value, location.origin)` 解析并校验 `protocol` 只允许 `http:`/`https:`（或只允许站内相对路径），拒绝 `javascript:`、`data:`、`vbscript:` 等；参数名与目标映射用白名单，不直接透传 URL。
- 防御：表单 `action` 不取用户输入；确需动态提交时固定 action、把用户数据放隐藏字段。
- 防御：部署 CSP（`script-src` 不含 `unsafe-inline`）可降低 `javascript:` 导航的可执行性，但不能替代协议校验。
