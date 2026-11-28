---
id: web-generic-xss-tag-regex-html-tokenizer-bypass
title: 标签/属性正则过滤的 HTML 词法差异绕过：省略 > 的未闭合标签、</style > 内空白、on 与 = 换行拆开
type: scenario
domain: web
path: web/generic/xss
technique: tag-regex-html-tokenizer-differential
aliases:
- 未闭合标签 XSS
- </style > 绕过
- onerror 换行绕过
- 正则过滤标签绕过
- HTML 词法解析差异
- 省略尖括号闭合
tags:
- xss
- filter-bypass
- regex
- html-parser
- tokenizer
- newline
- unclosed-tag
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:43:53+08:00'
  notes: 已对照原文 0x06（/auto|on.*=|>/ig 用换行拆 on 与 =）、0x07（/<\/?[^>]+>/gi 省略结尾 > 的未闭合 img）、0x08（</style > 与 </style 换行 > 结束标签空白）三关逐一核对，机制与 payload 均与原文一致。dedup 与 BeautifulSoup 解析器差异卡（真解析器 vs 正则）不同链；与同批 keyword-tag-split 卡交叉引用合理；dup-scan 无本篇 pair。未复现。
---

## 一句话结论

用正则删除标签或匹配属性时有三类典型 HTML 词法差异可利用：`/<\/?[^>]+>/` 要求标签以 `>` 结尾，去掉 `>` 的未闭合 `<img ... onerror=...` 不匹配但浏览器仍解析执行；精确匹配 `</style>` 时在结束标签名后插入空格/换行（`</style >`、`</style\n>`）浏览器仍视为结束标签；`/on.*=/` 的点号不跨行，把 `onerror` 与 `=` 用换行拆开仍是合法属性赋值。

## 原理

- **正则不是 HTML 解析器**：常见过滤用 `<[^>]+>`、`</style>`、`on\w+=` 等模式做字符串级匹配，但 HTML tokenizer 对空白、换行、标签闭合与 EOF 的容忍度远高于这些正则。
- **未闭合标签**：HTML 规范允许开始标签在输入结束（EOF）时仍被解析，浏览器会创建元素并处理已出现的属性；`/<\/?[^>]+>/` 由于缺少结尾 `>` 不匹配，payload 原样输出后 `<img src=x onerror=alert(1)` 仍会创建 img 并触发 onerror。
- **结束标签内的空白**：HTML 结束标签语法允许标签名与 `>` 之间存在空白（空格、换行、制表符等），`</style >` 与 `</style\n>` 都能结束 style 元素；正则 `/<\/style>/` 只匹配无空白的字面串，因此可逃逸。
- **属性名与等号之间允许换行/空白**：事件属性本质是 HTML 属性，`onerror\n=alert(1)` 在 HTML 解析后等价于 `onerror=alert(1)`；正则 `/on.*=/` 中的 `.` 默认不匹配换行（未开 `s` 修饰），所以换行可断开匹配。
- 共同根因：过滤在字符串/单行层面，浏览器在 HTML token 层面解析；空白与 EOF 是 token 化的合法部分。

## 触发条件

- 过滤逻辑使用上述（或类似）正则，且未做换行归一化、未用 HTML 解析器。
- 输入在 HTML 标签/属性上下文输出，且对应的标签/事件属性未被服务端白名单限制。
- 浏览器对未闭合标签与结束标签空白按规范解析。

## 利用步骤

1. 判断过滤类型：能否用 `<`、`>`、`onerror`、`style` 等关键字触发拦截，观察被替换/删除的内容。
2. 未闭合标签：提交 `<img src=x onerror=alert(1)`（不带结尾 `>`），观察是否弹窗。
3. 结束标签空白：若输入位于 `<style>` 内，提交 `</style ><script>alert(1)</script><style>` 或把 `</style` 与 `>` 用换行拆开。
4. 属性换行：提交 `type="image" src="" onerror` 换行 `=alert(1)`（或 `onerror` 与 `=` 之间加换行/制表符），确认事件仍触发。
5. 组合使用：先闭合容器（style/textarea 等），再注入未闭合事件标签，减少被整体匹配的机会。

## PoC

```html
<!-- 未闭合标签：正则 <\/?[^>]+> 不匹配 -->
<img src="x" onerror="alert(1)"

<!-- 结束标签加空白：正则 </style> 不匹配 -->
</style ><script>alert(1)</script><style>

<!-- 或 -->
</style
><script>alert(1)</script><style>

<!-- 属性名与等号换行：正则 /on.*=/ 不跨行 -->
type="image" src="" onerror
=alert(1)
```

原文 0x06/0x07/0x08 实测三种写法均成功过关。

## 变体与关联

- 变体：空白可换成 Tab、换页、多个空格；HTML 对属性名与 `=`、`=` 与值之间的空白都容忍。
- 变体：开始标签内 `/` 可替代空白分隔属性；结束标签也可用 `</script foo>` 等带垃圾属性的形式（部分解析器仍结束元素）。
- 关联：[[web-generic-xss-filter-bypass-encoding-obfuscation]]（空白替代/双写/实体等通用绕过）、[[web-generic-xss-keyword-tag-split-blacklist-order]]（过滤顺序导致关键字重组）、[[web-generic-xss-beautifulsoup-findall-parser-differential-bypass]]（解析器差异）。
- 关联：mXSS/DOMPurify 场景中未闭合标签也会引起重解析差异。

## 检测与防御

- 防御：不要用正则清除标签；使用 HTML 解析器（如 HTMLPurifier、DOMPurify）按白名单允许标签与属性，并对输出做上下文编码。
- 防御：过滤前先做换行/空白归一化，事件属性一律禁止；对 `<style>`、`<textarea>` 等文本容器内的输出做转义。
- 防御：CSP 限制 inline script 与事件处理器（`unsafe-inline` 关闭）可降低此类 payload 的实际危害。
- 检测：请求中出现未闭合标签、`</style ` 等结束标签空白、事件名与 `=` 之间换行；响应中出现可疑事件属性。
