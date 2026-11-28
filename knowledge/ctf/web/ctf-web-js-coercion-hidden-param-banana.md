---
id: ctf-web-js-coercion-hidden-param-banana
title: CTF 前端 JS 混淆隐藏参数：HTML 注释定位脚本后用一元加号 NaN 强制转换还原 ('b'+'a'+ +'a'+'a') → banana
type: scenario
domain: ctf
path: ctf/web
technique: js-coercion-hidden-param-recovery
aliases:
- html_actuator.js
- my_favorite_fruit
- baNaNa
- JS 隐式类型转换
- changelog 注释线索
tags:
- ctf
- web
- javascript
- type-coercion
- source-review
- obfuscation
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:21+08:00'
  notes: 已对照原文与img11-15核对：changelog注释指向html_actuator.js、胜利分支 ('b'+'a'+ +'a'+'a').toLowerCase()、Console求值得banana、/getflxg?my_favorite_fruit=banana 得flxg{8G6so5g-FLXG-4e3ccc8aa4}，均一致；修正：'a'+ +'a' 中第一个+是字符串拼接运算符、第二个是一元加号（原卡写反）。按JS ToNumber语义核对，未跑Node/未复跑目标。
---

## 一句话结论

页面源码的 HTML 注释里留有一条 changelog，指向真正决定「胜利后请求哪个 URL」的混淆 JS 文件；其中 `('b'+'a'+ +'a'+'a').toLowerCase()` 利用一元加号把非数字字符串 `'a'` 转成 `NaN`，得到 `"baNaNa"` 再小写为 `"banana"`——在 Console 里求值该表达式即可还原隐藏参数，直接请求对应接口拿到 flag。

## 原理

- **一元加号做数值转换**：JS 的 `+x` 对字符串先做 ToNumber；`'a'` 不是合法数字字面量，转换结果为 `NaN`。`'a'+ +'a'` 中第一个 `+` 是字符串拼接运算符、第二个 `+` 才是一元加号（ToNumber），所以该片段等价于 `'a' + NaN`。
- **字符串与 NaN 相加是字符串拼接**：`'b'+'a'` 得 `"ba"`，`"ba" + NaN` 得 `"baNaN"`，再 `+ 'a'` 得 `"baNaNa"`；`toLowerCase()` 后正好是 `"banana"`。这串表达式在源码里看不出 `banana` 字面量，属于廉价的字符串混淆/防呆。
- **代码路径由 HTML 注释泄露**：`<!-- changelog: - 2020/10/31 getflxg @ static/js/html_actuator.js -->` 直接给出关键文件位置；读取该 JS 得到胜利分支的 URL 拼接逻辑，失败分支只请求空参数（回显「还没有大成功，不能给你 flxg」），可据此确认参数格式。
- **为什么成立**：前端逻辑与常量对用户完全可见，混淆只增加阅读成本；任何能在 Console 求值或脑内推导表达式的选手都能还原。服务端只按 `my_favorite_fruit=banana` 判断，不校验请求来源。

## 触发条件

- 应用/题目把关键逻辑放在前端 JS，且参数由可见表达式拼接。
- HTML 注释、sourcemap、changelog 等留下文件索引线索。
- 服务端按固定参数值返回敏感结果，未做身份或来源校验。

## 利用步骤

1. 查看网页源代码，发现 changelog 注释指向 `static/js/html_actuator.js`。
2. 打开该 JS，定位 `won` 分支：`url = "/getflxg?my_favorite_fruit=" + ('b'+'a'+ +'a'+'a').toLowerCase()`。
3. 在 Console 求值 `('b'+'a'+ +'a'+'a').toLowerCase()`，得到 `"banana"`。
4. 直接访问 `/getflxg?my_favorite_fruit=banana`，获得 flag（失败基线可用空参数对照：返回「还没有大成功」）。

## PoC

```javascript
// Chrome DevTools Console
('b'+'a'+ +'a'+'a')            // "baNaNa"
('b'+'a'+ +'a'+'a').toLowerCase()  // "banana"
```

```http
GET /getflxg?my_favorite_fruit=banana HTTP/1.1
Host: target
```

## 变体与关联

- **同类 JS 混淆常量**：`+'a'`→NaN、`[]+{}`、`!![]`、`(0.1+0.2)` 浮点误差、`atob`/`String.fromCharCode` 拼串；先 Console 求值再手算。
- **线索来源**：HTML 注释、`sourceMappingURL`、webpack chunk 名、版本更新日志（changelog）中的文件路径。
- **关联**：[[ctf-web-react-state-credential-extraction]]（从前端 bundle 提取凭据）、[[web-generic-rs-hidden-api-direct-xhr-bypass]]（从前端 JS 找隐藏接口直接调用）。

## 检测与防御

- 检测：CTF/测试环境关注对隐藏接口的直接请求；真实业务中监控对未在 UI 暴露的 API 的调用。
- 防御：不要把「口令」一类秘密放在前端表达式里（无论是否混淆）；关键结果接口做服务端授权校验，前端逻辑只作展示。
