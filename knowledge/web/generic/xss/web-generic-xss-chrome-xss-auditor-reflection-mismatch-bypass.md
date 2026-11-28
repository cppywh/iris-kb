---
id: web-generic-xss-chrome-xss-auditor-reflection-mismatch-bypass
title: Chrome XSS Auditor 反射比对绕过：输出端实体编码使响应 token 与 URL 不一致，反射型 payload 免于拦截
type: scenario
domain: web
path: web/generic/xss
technique: xss-auditor-reflection-mismatch
aliases:
- XSS Auditor 绕过
- Chrome XSS 过滤器绕过
- X-XSS-Protection 绕过
- 反射比对绕过
- 响应与 URL 不一致绕过
tags:
- xss
- filter-bypass
- chrome
- xss-auditor
- reflection
- html-entity
- legacy-browser
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V808
  verified_at: '2026-11-15T09:32:02+08:00'
  notes: 已对照原文与26张截图核对：Auditor 原理、拦截日志、xsstest8 绕过后弹窗均一致；已修正差异锚点描述（原文称实体字符，截图响应实为固定字符串 px_xss），并同步 staging 与知识库。原文未给具体版本（仅“低版本谷歌浏览器”），未设 versions。旧版 Chrome 环境未复跑。
---

## 一句话结论

开启 XSS Auditor 的旧版 Chrome 在 HTML 解析阶段把响应中出现的危险 token 与请求 URL 原文做比对，二者一致就判定为反射型 XSS 并拒绝执行脚本；只要服务端在输出时对 payload 中某个字符做了变换（如把 `"` 编码成 `&quot;`），使响应 token 与 URL 不再逐字一致，Auditor 的比对即失效，而浏览器仍按原始结构解析并执行脚本。

## 原理

- **Auditor 的检测模型**：Chrome（约 Chrome 4 至 78）的 XSS Auditor 在渲染前扫描响应 HTML，解析出标签、属性、脚本内容等 token；发现疑似由请求数据反射而来的危险内容时，会把它与 URL（查询串、路径等请求原文）比对——如果响应里的片段能在 URL 中找到同样的数据，就认定为反射型 XSS，阻止脚本执行并在控制台输出 `The XSS Auditor refused to execute a script ... because the server's response contained the query string ...`。
- **比对而非语义分析**：它判断的是“响应与请求是否一致”，并不真正判断 payload 在目标上下文里是否可执行。因此任何让两者出现文本差异的服务端处理都能破坏判定：HTML 实体编码（`"`→`&quot;`、`<`→`&lt;`）、引号替换、大小写转换、截断、Base64 解码后再输出、Unicode 规范化等。
- **本卡的具体差异点**：页面把同一参数反射到多处 HTML 上下文，其中属性值/文本位置会对 `"` 做替换（原文称“实体字符”，截图中响应实际替换为固定字符串 `px_xss`）；payload `<!--</script><script >"=alert(1)</script>` 中作为“差异锚点”的 `"` 在响应里被改写、URL 里仍是 `"`，Auditor 找不到一致的反射片段，于是放行；浏览器的 HTML/JS 解析仍按注入后的脚本结构执行 `alert(1)`。
- **与普通 WAF 的区别**：Auditor 是浏览器端的“反射一致性”检测，只在响应与请求高度相似时触发；它对存储型 XSS 和服务端已编码/改写的反射基本无效。IE 的 XSS Filter 与其机制不同，不能用同一套思路推断。
- **边界**：Chrome 78（2019 年）已移除 XSS Auditor，现代 Chrome 不再有该检测，X-XSS-Protection 也被废弃；本卡只适用于仍启用 Auditor 的旧版 Chrome/内嵌 Chromium，或作为理解“反射比对型过滤器”的通用案例。原始反射点本身必须可执行（过滤器只拦截、不改写响应）才谈得上绕过。

## 触发条件

- 目标页面存在可执行的反射型 XSS，但被测浏览器启用了 XSS Auditor（旧版 Chrome 默认开启，或响应头 `X-XSS-Protection: 1`）。
- 未做绕过时，payload 在响应中的文本与 URL 原文一致，被 Auditor 拦截（控制台出现 refused to execute a script / contained the query string 提示）。
- 服务端对反射内容存在至少一种字符级变换（本卡为 `"` 的实体字符/固定字符串替换），且该变换不破坏实际执行所需的 HTML/JS 结构。
- 反射内容落在 HTML/脚本上下文，变换后的响应仍能形成可执行脚本。

## 利用步骤

1. 用简单 payload（如 `<!--</script><script >alert(1)</script>`）确认反射点可执行，同时在旧版 Chrome 中观察 Auditor 拦截日志，确认拦截原因是“响应包含与 URL 相同的查询串”。
2. 对比 URL 与响应源码，找出服务端会改写的字符及改写规则（本例：属性值中的 `"` 被替换——原文称“实体字符”，截图中为固定字符串 `px_xss`；JS 输出中的 `<` 被反斜杠转义）。
3. 在 payload 的危险片段中安排这个会被改写的字符，使响应 token 与 URL 不再一致，同时不影响解析执行；本例把新 script 的内容写成 `"=alert(1)`（`"` 被替换后，输出的危险 token 与 URL 中的 `"=alert(1)` 不同）。
4. 发送 `?px=<!--</script><script >"=alert(1)</script>`，确认旧版 Chrome 中 alert 执行且控制台无 Auditor 拦截；若仍被拦截，换用其他被服务端改写的字符（`<>`/引号/空白）重建差异锚点。
5. 在真实目标上把 `alert(1)` 换成窃取 Cookie/发起请求的载荷；注意 Auditor 对“与 URL 完全一致的 payload”仍会拦截，保持差异是绕过成立的关键。

## PoC

```text
# 被拦截：响应与 URL 一致
https://target/xsstest8/?px=<!--</script><script >alert(1)</script>

# 绕过：URL 中的 " 在响应中被替换（原文称实体字符，截图中为 px_xss），输出与 URL 不一致
https://target/xsstest8/?px=<!--</script><script >"=alert(1)</script>
```

原文在旧版 Chrome 的实验环境中截图验证：第一条触发 `The XSS Auditor refused to execute a script ...`，第二条正常弹出 `alert(1)`（Console 仍有其他语法错误属正常现象）。本库未复跑，且现代 Chrome 已无 Auditor，需在旧版浏览器验证。

## 变体与关联

- **差异锚点变体**：除 `"` 的实体字符/固定字符串替换外，任何服务端改写都可作为锚点——`<`/`>` 被反斜杠或实体转义、单引号被替换、某些字符被删改、大小写转换、输出截断、二次解码后再输出；核心是“响应中的危险片段 ≠ URL 原文”。
- **payload 变体**：本例 payload 依赖 `<!--` 与 `</script>`/`<script >` 的 HTML 脚本数据状态切换，把多输出点页面改写成可执行脚本；解析器状态的细节见 [[web-generic-xss-script-tag-html-comment-double-escape]]，四处同步输出的配平见 [[web-generic-xss-four-point-sync-nested-template-length-limit]]。
- **同源思路**：JSONP 劫持用 `<script src>` 跨域取数，本质也是利用“浏览器不校验内容来源”；反射比对型 WAF/网关同样可通过“输出与请求不一致”绕过，但需逐个确认其比对规则。
- **边界**：Chrome 78+ 无 Auditor；服务端若对危险字符做完整转义导致 payload 不可执行，差异锚点本身也会失效，此时属于输出编码修复而非过滤器绕过。

## 检测与防御

- **防御**：不要依赖浏览器 XSS Auditor 作为防护；在服务端按输出上下文做正确编码（HTML 实体、JS 字符串转义、URL 编码），对同一参数的多处输出统一处理，避免“一处编码、一处原样”的可利用差异。
- **清理旧环境**：升级浏览器/内嵌 Chromium，移除 `X-XSS-Protection` 的依赖；现代浏览器已废弃该机制。
- **检测**：日志中同时出现 `<!--`、`</script>`、`<script` 与实体编码/引号变换痕迹的请求；旧版浏览器客户端上报的 Auditor 拦截事件；同一参数在响应中出现多处且编码策略不一致的页面应列为反射型 XSS 审计重点。
- **审计**：反射比对型过滤器只适合作为告警，不能作为拦截依据；对多输出点页面检查每处上下文是否独立正确编码。
