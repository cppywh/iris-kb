---
id: web-generic-browser-extension-postmessage-forged-message
title: 浏览器扩展内容脚本未校验来源：网页用 window.postMessage 伪造消息驱动扩展特权逻辑
type: scenario
domain: web
path: web/generic
technique: browser-extension-postmessage-message-spoofing
aliases:
- 扩展消息伪造
- postMessage 调用扩展逻辑
- content script 消息欺骗
- 网页到扩展消息注入
- Chrome 扩展 postMessage
tags:
- web
- browser-extension
- postmessage
- chrome
- content-script
- message-spoofing
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V803
  verified_at: '2026-11-15T06:05:29+08:00'
  notes: 已对照原文与全部11张图片核对：图13百度首页控制台 window.top.postMessage({msgType:...,msgData:{fp:'李云龙你意大利炮呢?'}},'*') 触发 Chrome 通知，与卡一致；dedup 顶层候选（NTP title XSS、data-iframe postMessage DOM XSS、Wappalyzer hook 等）均非同链，dedup_review 理由成立；未验证点：原文正文仅为风险提示，'内容脚本监听 message 并转发后台调用通知/存储/请求'为对截图机制的合理推断，仅通知弹出被截图证实，其余特权 API 升级属推断；原文无组件版本，未实际复现
---

## 一句话结论

当 Chrome 扩展的内容脚本用 `window.addEventListener('message')` 监听网页消息，并把 `event.data` 转发给扩展后台或 UI、却不校验 `event.origin` 与 `event.source` 时，任意网页（或存在 XSS 的页面）都能构造同结构的 `postMessage` 消息，直接调用扩展的通知、存储、请求等特权逻辑；原文在百度首页控制台发送一条伪造消息，即成功让某扩展弹出包含攻击者字符串的通知。

## 原理

- 内容脚本运行在浏览器的隔离世界，虽然不能直接访问页面的 JS 变量，但与页面共享 DOM 和 `window` 的消息事件总线：页面 JS 调用 `window.postMessage(data, '*')` 时，内容脚本注册在 `window` 上的 `message` 监听器会收到该事件，`event.data` 完全由页面控制。
- 如果内容脚本只看 `event.data.msgType` 等业务字段就分发，不校验 `event.origin` 是否为预期站点、不校验 `event.source` 是否为自己嵌入的 iframe，也不对消息结构做白名单，那么该页面上的任意脚本（攻击者注入的 XSS、恶意页面自身脚本）都能伪造合法消息。
- 内容脚本通常会把消息经 `chrome.runtime.sendMessage` 交给后台，后台再调用 `chrome.notifications`、`chrome.storage`、`chrome.cookies`、`chrome.tabs` 等特权 API；消息处理逻辑若不在后台再次校验来源，就形成「网页 → 内容脚本 → 扩展后台」的越权调用通道。
- 原文示例中，页面控制台执行 `window.top.postMessage({msgType: ..., msgData: {fp: "李云龙你意大利炮呢?"}}, "*")`，某扩展随即弹出包含该字符串的通知，说明消息数据未经校验直达扩展的通知 UI。

## 触发条件

- 受害者安装了目标扩展，且其内容脚本被注入到攻击者可控页面（`matches` 覆盖该站点或 `<all_urls>`）。
- 内容脚本监听 `window` 的 `message` 事件，并把 `event.data` 用于扩展逻辑，未校验 `origin`/`source`，也未做消息结构白名单。
- 消息处理链路可达通知、存储、网络请求等有实际效果的特权 API；若消息内容再被拼进 `innerHTML`/`eval`，还可升级为扩展页面 DOM XSS。
- 页面允许执行 JS（攻击者页面或存在 XSS 的业务页面均可）。

## 利用步骤

1. 确认页面已加载目标扩展的内容脚本（可从扩展源码、公开仓库、页面 DOM 变化、错误日志推断消息格式与 `msgType` 取值）。
2. 在页面控制台或注入的 JS 中发送伪造消息：`window.postMessage({msgType: "...", msgData: {...}}, "*")`；若监听方在 iframe 中，可向 `window.top` 或对应窗口发送。
3. 观察扩展 UI 是否响应（通知/弹窗/页面变化），确认消息被接受并执行。
4. 按已知消息类型尝试触发更高价值逻辑（写 storage、发起带权限请求、打开 tab、修改 cookie 等），评估实际影响。

## PoC

```javascript
// 在目标网页控制台或 XSS 注入点执行
window.top.postMessage({msgType: "被省略的消息类型", msgData: {fp: "伪造内容"}}, "*");
// 结果：安装了该扩展的浏览器弹出内容为「伪造内容」的系统通知
```

原文截图显示在百度首页控制台发送后，Chrome 通知栏出现由某扩展弹出的自定义提醒，证明网页可驱动扩展逻辑。

## 变体与关联

- 若扩展使用 `chrome.runtime.onMessageExternal` 与 `externally_connectable` 接受外部消息，则匹配域名下的页面可直接 `chrome.runtime.sendMessage(extensionId, msg, cb)` 调用后台；同样需要校验 `sender`，否则任意匹配站点可伪造。
- 若扩展把消息内容拼进 `innerHTML` 或 `eval`，可从消息伪造升级为扩展页面 DOM XSS（原文未演示，仅提示避免直接加载进 js/DOM）。
- 与被页面的 `postMessage` 接收端未校验来源导致的 DOM XSS（如 [[web-generic-xss-data-iframe-postmessage-innerhtml]]）不同：本卡的目标不是页面 DOM sink，而是被动消息驱动的扩展特权逻辑。
- 与 [[web-generic-xss-csp-dangling-markup-base-target-window-name-csrf]] 的 window.name 通道类似，本质都是「页面可控输入未经校验进入扩展/业务逻辑」。

## 检测与防御

- 扩展开发：`message` 监听器必须校验 `event.origin` 与 `event.source`（只接受自己注入的 iframe 或预期站点），对 `msgType` 做枚举白名单，对 `msgData` 做 schema 校验；不要直接把消息内容送进 `innerHTML`/`eval`。
- 外部消息：用 `externally_connectable` 精确限定允许的域名，并在 `onMessageExternal` 中校验 `sender.id`/`sender.url`。
- 后台二次校验：后台不要信任内容脚本转发的数据，关键操作前重新校验来源与参数；通知/tab 等特权 API 只接受结构化字段。
- 检测：页面出现发往自身或顶层的 `postMessage`、且数据含扩展消息字段（msgType/msgData 等）；扩展侧监控异常消息来源与频率；用户侧留意扩展权限（`<all_urls>`、notifications）与异常通知。
