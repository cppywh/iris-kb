---
id: web-generic-xss-keyword-tag-split-blacklist-order
title: XSS 黑名单与标签清洗顺序颠倒：al<c>ert / javasc<c>ript 拆分关键字，去标签后重组执行
type: scenario
domain: web
path: web/generic/xss
technique: xss-keyword-tag-split-filter-order
aliases:
- 标签拆分关键字 XSS
- al<c>ert
- javasc<c>ript
- XSS 过滤顺序绕过
- strip_tags 重组关键字
- 空格过滤首位绕过
tags:
- xss
- bypass
- blacklist
- filter-order
- strip-tags
- regex
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:39:12+08:00'
  notes: 已对照原文关卡15核对：javascript:alert(1) 与 javasc<c>ript:alert(1) 均被拦、javasc<c>ript:al<c>ert(HackingLab) 弹窗成功，及「空格前有字符即被拦、首位空格可通过」的关卡15测试均与卡一致；过滤顺序为先黑名单后去标签系原文响应差异推断（原文未给源码），卡内已注明并保留 confidence medium。dedup 与 filter-bypass-encoding-obfuscation/svg 载体/属性逃逸卡非同一链；dup-scan 无本篇 pair。未复现。
---

## 一句话结论

当后端先用关键字黑名单检查原始输入（`alert`、`javascript` 等），之后才移除/清洗 HTML 标签时，把关键字用任意无害标签拆开（`al<c>ert`、`javasc<c>ript`）可让黑名单看不到完整关键字，而去标签步骤又把片段拼回 `alert`/`javascript`，最终输出仍可执行；同类正则会拦截「前面有字符的空格」，可用首位空格或不加空格绕过。

## 原理

- 过滤顺序错误：安全处理由「黑名单匹配」与「标签清洗」两步组成，正确顺序是先解码/规范化并清洗，再对结果做检查；若实现先检查原始串、再 `strip_tags`（或 `preg_replace('/<[^>]*>/','')`），检查对象与最终输出就不是同一个字符串。
- 关键字拆分：原始输入 `al<c>ert` 不包含子串 `alert`，`javasc<c>ript` 不包含 `javascript`，黑名单正则/字符串查找都不命中；随后标签移除把 `<c>` 删掉，输出变成 `alert` / `javascript:`，在 `javascript:` URL 或事件属性上下文里恢复执行语义。
- 浏览器/服务端双层解析差异是这类绕过的共同根源：检查发生在「原始字符串」层，攻击载荷生效发生在「清洗后的 HTML/JS」层。
- 空格过滤：实验表现为「空格前面只要有字符就被拦」（形如 `/\S\s/` 或「非空白 + 空白」的匹配），因此把空格放在输入首位可以通过；事件属性之间也可以完全不用空格，用引号闭合或 `/` 分隔即可。

## 触发条件

- 输入会进入 `href`/`javascript:` 伪协议或事件属性等可执行上下文，且标签清洗后未再做编码/检查。
- 后端黑名单在标签清洗之前执行；清洗使用 `strip_tags` 或宽松的正则（未知标签 `<c>` 会被整段删除）。
- 关键字黑名单只做简单子串/正则匹配，不具备 HTML 解析能力。

## 利用步骤

1. 输入 `javascript:alert(1)`，确认被拦截。
2. 输入 `javasc<c>ript:alert(1)`，仍被拦截，说明 `alert`（而非仅 `javascript`）也在黑名单中。
3. 同时拆分两个关键字：`javasc<c>ript:al<c>ert(1)`，若清除标签后重组成 `javascript:alert(1)`，即可弹窗。
4. 若空格被过滤：把空格放在第一位（` al<c>ert(1)`），或在事件属性中省略空格：`'onmouseover=al<c>ert(1)>`。
5. 按目标上下文替换 `alert` 为实际利用代码（Cookie 读取、请求外发等）。

## PoC

```html
<a href="javasc<c>ript:al<c>ert(1)">click</a>
```

在上例中，若后端把输入输出到 `href` 并在黑名单检查之后移除标签，`<c>` 被删后即还原为 `javascript:alert(1)`。

原文实测可弹窗的最小串：

```text
javasc<c>ript:al<c>ert(HackingLab)
```

无空格事件属性变体：

```text
'onmouseover=al<c>ert(HackingLab)>
```

说明：`<c>` 只是示例标签名，任意会被清洗掉的未知标签均可；原文未给出过滤源码，真正起作用的顺序是依据两次测试的响应差异推断。

## 变体与关联

- 标签名可换成 `<x>`、`<foo>` 等；若清洗是 `strip_tags`，未知标签整体删除，效果相同。
- 若黑名单在清洗后执行则本技巧失效（`al<c>ert` 清洗后含 `alert` 会被拦）；这时改用大小写、实体、双写等方式，见 [[web-generic-xss-filter-bypass-encoding-obfuscation]]。
- 空格正则是常见实现缺陷：`\S\s` 类模式只拦「非空白后跟空白」，首位空白、`/` 分隔、引号闭合都能绕过。
- 关联：[[web-generic-xss-blacklist-attr-breakout-onmouseover-dom-exfil]]（属性逃逸 + onmouseover 载体）、[[web-generic-xss-scriptless-execution-vectors]]（无 script 标签执行载体）。

## 检测与防御

- 防御：按「解码 → 规范化 → 清洗/编码 → 再校验」的顺序处理；不要先查黑名单后清洗。
- 防御：输出按上下文编码（HTML 实体、属性引号转义、URL scheme 白名单），使用成熟的 HTML sanitizer（DOMPurify、HTMLPurifier）而不是自写正则。
- 防御：对 `javascript:` 等危险 scheme 做白名单校验，事件属性统一禁止或 CSP 限制 inline script。
- 检测：请求中出现被标签拆开的关键字（`al<`、`javasc<`）、未知标签嵌入单词、以及「非空白+空白」异常模式；关注清洗前后字符串不一致的日志。
