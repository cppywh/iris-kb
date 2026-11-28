---
id: web-generic-xss-html-comment-close-bang-bypass
title: HTML 注释 --!> 闭合绕过：--> 被过滤或替换时用 --!> 提前结束注释注入脚本
type: scenario
domain: web
path: web/generic/xss
technique: html-comment-end-bang-bypass
aliases:
- --!> 闭合注释
- HTML 注释绕过
- 注释内 XSS
- comment end bang
- <!-- 注释注入
- --> 被过滤
tags:
- xss
- html
- comment
- parser
- filter-bypass
- browser
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:43:49+08:00'
  notes: 已对照原文 0x05 与本地 img/12.jpg（表情图，即替换注释结束符后半部的占位）核对：--!><script>alert(1)</script><!-- 的闭合与尾部注释保持与原文一致，HTML comment end bang 状态为规范行为。dedup 与 script data 双转义、document.write 注释逃逸卡均非同一链；dup-scan 无本篇 pair。未复现。
---

## 一句话结论

当用户输入被输出在 `<!-- ... -->` HTML 注释中、且服务端过滤或替换了标准的 `-->` 结束符时，HTML 规范还允许用 `--!>` 结束注释；提交 `--!><script>alert(1)</script><!--` 即可提前闭合注释执行脚本，同时用末尾的 `<!--` 让剩余模板内容继续处于注释中，保持页面语法完整。

## 原理

- HTML 解析器对注释有多个状态：comment start、comment、comment end、comment end bang 等。进入 comment end bang 状态后遇到 `>` 即结束注释，因此 `--!>` 与 `-->` 一样可以合法结束注释（浏览器广泛支持）。
- 很多防护只在字符串层删除/替换 `-->`（或把 `--` 替换成空），并未考虑 `--!>` 这个等价结束序列；过滤器与浏览器解析器对“注释如何结束”的规则不一致。
- Payload 构造：输入 `--!><script>alert(1)</script><!--`。第一个 `--!>` 结束原有注释；`<script>` 被执行；末尾 `<!--` 开启一个新注释，把模板自带的 `-->` 及后续 HTML 吞掉，避免页面结构被破坏。
- 该技巧适用于反射型/存储型的“注释上下文”注入，例如调试注释、`<!-- 用户输入 -->` 模板、被注释掉的表单片段等。

## 触发条件

- 输入被原样（或仅做部分转义）输出在 HTML 注释内部。
- 服务端对 `-->` 做了过滤/替换，或只拦截 `-->` 而不拦截等价结束序列。
- 浏览器按 HTML 规范解析 `--!>`（主流浏览器均支持）。

## 利用步骤

1. 确认注入点位于注释内：查看页面源码中 `<!--` 与 `-->` 的包裹关系。
2. 提交 `--!><script>alert(1)</script><!--`，观察注释是否被提前闭合、脚本是否执行。
3. 若模板尾部还有内容，调整末尾 `<!--` 的数量/位置，确保剩余部分不产生可见错误。
4. 按目标上下文替换为实际利用代码（Cookie 读取、请求外发等）。

## PoC

```html
<!-- 正常页面：<!-- 这里是用户输入 -->
--!><script>alert(1)</script><!--
```

渲染结果示意：

```html
<!-- 这里是用户输入 --!><script>alert(1)</script><!-- -->
```

原文 0x05 实测：`--!><script>alert(1)</script><!--` 成功弹窗通关。

## 变体与关联

- 变体：`--!>` 的空格/大小写变体（如 `--! >`）在不同解析器中表现可能不同，需以目标浏览器测试为准；有些老解析器接受 `-- >` 等非标准形式。
- 变体：若 `--` 被整体替换为空，可尝试拆分成多段（`-` 与 `-!>`）或使用服务端只替换一次的缺陷。
- 关联：[[web-generic-xss-script-tag-html-comment-double-escape]]（HTML 注释与 script data 双转义状态）、[[web-generic-xss-filter-bypass-encoding-obfuscation]]（其它字符串层过滤绕过）。
- 关联：注释上下文也常见于条件注释、SSI/模板注释；mXSS 场景可结合解析器重排。

## 检测与防御

- 防御：不要把人可控内容放进 HTML 注释；必须放时对 `<`、`>`、`-` 做转义或整体编码，并把 `--!>` 与 `-->` 一并处理。
- 防御：注解内容用模板引擎的注释（服务端渲染时移除），而不是输出到响应 HTML 中。
- 检测：请求中出现 `--!>`、`<!--`、`-->` 组合；响应中注释内出现标签/脚本。
- 检测：CSP 限制 inline script；对输出做 HTML 上下文编码（如 `textContent`/模板自动转义）。
