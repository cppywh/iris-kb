---
id: ctf-web-range-slider-value-client-tamper
title: CTF 前端 range 滑杆被 JS 锁掉目标值：URL 参数、DevTools 直接赋值与改 step 三处绕过
type: scenario
domain: ctf
path: ctf/web
technique: range-slider-client-value-tamper
aliases:
- FLAG 提取器
- 滑杆值篡改
- number=1
- input range value
- step 修改
tags:
- ctf
- web
- client-side-validation
- dom-tampering
- range-input
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:18+08:00'
  notes: 已对照原文全部截图核对：img01提交0、img02小数提示、img03 ?number=1得flag{hr6Ku81-HappyHacking2020-4ff07dcb8d}、img04 JS把1改成1.00001/0.99999、img05/06 Console赋值、img07 Elements value=1、img09 step=1、img10滑杆停在1，均与卡一致；修正：截图显示「你想提取的flag数量」不随URL参数刷新（提交后仍显示0），故删去“页面按参数回填value”说法。未复跑目标。
---

## 一句话结论

页面用 `input type=range` 让用户拖动选择一个数字，同时在 `input` 事件里把「刚好等于目标值」的输入强行改成邻近小数（如把 1 改成 1.00001/0.99999），使 UI 上永远无法停在目标值；但滑杆初值来自 URL 参数、数值只是客户端状态，直接在地址栏加 `?number=1`、在 DevTools 里给 `value` 赋值或在 Elements 里把 `value`/`step` 改掉，提交后服务端照常按收到的数字发 flag。

## 原理

- **数值来源在 URL**：示例页面把滑杆的数字与查询参数 `number` 关联（原文称滑杆数值由浏览器地址栏参数控制），直接请求 `/?number=1` 即等价于「滑杆停在 1 并提交」，完全绕过拖动。截图里提交后「你想提取的 flag 数量」仍显示 0，说明该展示文本不会自动随 URL 参数刷新，但服务端已按 `number=1` 处理并返回 flag。
- **客户端限制只是事件回调**：`$('#number').on('input', ...)` 里的 `if (value.toString() === "1") { value = 1.00001; ... }` 是对用户输入事件的纠正，它不改变「控件值可以被脚本/属性直接设置」这一事实。`$('#number')[0].value = 1` 在 Console 执行后不会触发同样的纠正（赋值通常不派发 input 事件），点击提交即为 1。
- **属性同样可改**：Elements 面板里把 `<input type="range" ... value="0" max="1.5" step="0.00001">` 的 `value` 改成 1，或把 `step` 改为 1，滑杆就能以合法步进停在 1。
- **为什么成立**：HTML 控件的 min/max/step/value 全是客户端状态，提交时随表单发送；服务端如果只按收到的 `number` 值判断（拒绝 0、小数等），任何能构造 HTTP 请求的人都能直接提交合法值。前端的「防 1」逻辑不构成安全边界。

## 触发条件

- 题目/应用依赖前端控件限制可提交值的范围或特定值（此处禁止等于 1）。
- 提交逻辑可由 HTTP 请求直接构造，服务端只校验数值本身。
- 页面把初值或可调参数暴露在 URL、DOM 或 JS 变量中。

## 利用步骤

1. 拖动滑杆提交 0 得到「没有 flag」的提示；提交小数得到「只能给你 1 个、2 个……没法给你 0.34 个 flag」的提示，确认服务端按数值判断。
2. 读 JavaScript，确认 `input` 事件把值 1 改写为 1.00001/0.99999，说明 UI 无法停在 1。
3. 任选一种绕过：
   - 地址栏直接访问 `?number=1` 后点提取；
   - F12 Console 执行 `$('#number')[0].value = 1;` 再提交；
   - Elements 中把该 input 的 `value` 属性改为 1；
   - 把 `step` 改为 1，再用方向键/滑杆拖到 1。
4. 提交后页面返回 flag。

## PoC

```http
GET /?number=1 HTTP/1.1
Host: target
```

```javascript
// DevTools Console：直接设置控件值（不触发 input 纠正）
document.querySelector('#number').value = 1;
```

或在 Elements 中把 `<input type="range" id="number" name="number" value="0" min="0" max="1.5" step="0.00001">` 的 `value` 改为 `1`（或 `step` 改为 `1`）。

## 变体与关联

- **同类前端值篡改**：`disabled`/`readonly` 控件、隐藏字段、只能通过 JS 校验的下拉框/单选按钮，都可用 DevTools 或直接构造请求绕过。
- **服务端应做校验**：若服务端同时校验「必须是正整数且来源可信」，URL 参数路线需要配合其它漏洞；本卡只覆盖「前端限制、服务端只用值」的常见形态。
- **关联**：[[ctf-web-disabled-button-attribute-removal]]（删除 disabled 提交）、[[web-generic-purchase-quantity-limit-client-side-only-bypass]]（数量上限仅前端校验）。

## 检测与防御

- 检测：CTF/测试环境中关注直接带 `number=1` 等参数的请求、Values 异常的提交；真实业务中监控绕过 UI 直接调用提交接口的流量。
- 防御：服务端对数值做范围/类型/业务规则校验，不信任前端控件状态；关键值不要由 URL 参数直接回填到表单状态。
