---
id: ctf-web-disabled-button-attribute-removal
title: CTF 前端 disabled 按钮：删除 disabled 属性或直接构造 POST 即可提交，服务端不校验点击来源
type: scenario
domain: ctf
path: ctf/web
technique: client-side-disabled-button-bypass
aliases:
- disabled 属性绕过
- 不能按的按钮
- 删除 disabled 提交
- 前端按钮禁用不是权限
tags:
- ctf
- web
- client-side-validation
- dom-tampering
- information-disclosure
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V766
  verified_at: '2026-11-14T15:46:02+08:00'
  notes: 已对照原文与图08/09核对：页面为 <form action="" method="post"> 内 <input disabled type=submit value=flag name=auth>（图08），删除 disabled 后提交返回 flag（图09），卡中示例/PoC POST auth=flag 与之一致。当前 dedup top 相关项为 ctf-web-range-slider-value-client-tamper（related，滑杆事件回调+URL 参数），与本卡 disabled 属性删除不同一条链，保留。未验证点：未复跑；CTF 环境无组件版本；frontmatter 无 sources/source。
---

## 一句话结论

页面提示“一个不能按的按钮”、按钮带 `disabled` 属性时，该属性只让浏览器不发送点击；在 DevTools 中删掉 `disabled`（或直接构造表单对应的 POST 请求）即可提交，服务端若只在页面上阻止点击，就会正常返回 flag。

## 原理

- `disabled` 是 HTML 的控件状态：浏览器据此禁止用户点击/聚焦该控件，表单提交时也不会包含被禁用控件；但它只是客户端渲染层的行为。
- 表单的真实动作由其 `action`/`method` 与控件 `name`/`value` 决定。示例中 `<input disabled type="submit" value="flag" name="auth">`，把 `disabled` 删除后点击，就等价于发送 `POST auth=flag`。
- 为什么成立：服务端没有校验“请求是否由可点击的按钮发出”，它只处理 HTTP 请求；攻击者完全可以用 curl/Burp 直接发同样的请求，前端 UI 状态不构成安全边界。

## 触发条件

- 按钮/链接被 `disabled`、`readonly`、CSS `pointer-events:none` 等前端方式禁用；
- 对应的提交逻辑仍由客户端可构造的请求完成，服务端未做额外授权校验。

## 利用步骤

1. 右键“检查元素”，定位提交按钮，看到 `disabled` 属性。
2. 在 Elements 面板双击该属性并删除（或把 `disabled` 改为 `false`）。
3. 点击按钮提交表单，页面返回 flag；也可按表单字段直接发包。

## PoC

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 9

auth=flag
```

也可以在 Console 中执行：

```javascript
document.querySelector('input[name=auth]').disabled = false;
```

## 变体与关联

- 变体：隐藏提交按钮（`display:none`）、`readonly` 输入框、前端 JS 校验后 `return false`，都可用改 DOM 或直接发包绕过。
- 变体：验证码/次数限制仅在前端计数时，同样直接请求接口即可跳过。
- 关联：[[code-analysis-reverse-anti-debug-js-devtools-shortcut-bypass]]（页面禁用 DevTools 时如何打开）、[[web-generic-vote-anti-replay-client-ua-cookie-ip-bypass]]（客户端防重绕过）、[[web-generic-purchase-quantity-limit-client-side-only-bypass]]（业务限制只在客户端）。

## 检测与防御

- 检测：服务端接受本应被 UI 禁用/隐藏的操作请求；日志中出现绕过 UI 的异常提交。
- 防御：授权与业务规则必须在服务端实现；前端 disabled 仅用于交互体验，不能作为访问控制；对关键动作做服务端状态与权限校验。
