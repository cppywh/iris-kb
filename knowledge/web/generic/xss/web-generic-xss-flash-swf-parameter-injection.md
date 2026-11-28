---
id: web-generic-xss-flash-swf-parameter-injection
title: Flash SWF 参数注入 XSS：sIFR getURL 与 ZeroClipboard.swf 的 arg01/arg02 ExternalInterface 注入
type: scenario
domain: web
path: web/generic/xss
technique: flash-swf-parameter-injection-xss
aliases:
- Flash XSS
- SWF XSS
- sIFR getURL XSS
- ZeroClipboard swf XSS
- FlashVars 注入
- arg01 arg02
- jpexs-decompiler
tags:
- web
- xss
- flash
- swf
- actionscript
- parameter-injection
- legacy
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:40:50+08:00'
  notes: 本篇无本地图片（外链未下载，img 目录为空），按 content.md level17-20 核对：level17/18 arg02=%20onmouseover=alert`1`、level19 sIFR version 参数→loc4→contentIsLink 判定→arg02=<a href=javascript:alert(1)>、level20 ZeroClipboard id 参数 %22))}catch(e){}if(!self.a)self.a=!alert(1)//%26width%26height 均与卡内 PoC 一致；JPEXS 反编译定位 getURL/ExternalInterface 的步骤与原文一致。修正步骤 4：原写成 &width&height 会变成独立查询参数，恢复原文 %26width%26height 编码。dedup 推荐 merge 仅命中自身 draft，无 Flash/SWF 同类卡，其余候选机制不同，保留。未验证点：原文截图不可本地核对，level20 payload 来源为靶场；Flash 已 EOL 已在卡内标注边界；靶场无组件版本，未设 affected_versions。
---

## 一句话结论

页面用 `<object>/<embed>` 加载 SWF 并把请求参数作为 FlashVars/URL 参数传入，而 SWF 内部通过 `ExternalInterface`/`getURL` 把参数写回页面或导航时，攻击者可在 `arg01`/`arg02` 等参数注入事件属性或 `javascript:` URL，由 SWF 在宿主页面上下文执行 JS；原文用 sIFR 的 `version`/链接判定与 ZeroClipboard.swf 的 `id` 参数分别验证。

## 原理

- **SWF 参数流**：Flash 页面通过 `FlashVars` 或 URL 查询串把参数传入 SWF，ActionScript 用 `loaderInfo.parameters`/`root.loaderInfo.parameters` 读取。若 SWF 把这些值拼接进 HTML（`ExternalInterface.call` 写 DOM）或作为导航目标（`getURL`），就形成把外部输入变成 DOM/JS 的 sink。
- **sIFR 链**：反编译 sIFR.swf 可见 `getURL` 调用，只有内容被判定为链接（`contentIsLink`）时才打开；`version` 参数进入 `loc4`（sIFR 内容）。传入 `<a href="javascript:alert(1)">xss</a>` 后，`contentIsLink` 认可 `<a>` 标签，`getURL('javascript:...')` 在宿主页面执行。
- **ZeroClipboard 链**：旧版 ZeroClipboard.swf 接受 `id` 参数并把其拼接进 `ExternalInterface` 的 JS 调用；攻击者用 `id="...))}catch(e){}if(!self.a)self.a=!alert(1)//` 之类闭合 JS 语法，再附 `width/height` 参数保证 SWF 加载，即可在页面执行 `alert`。
- **为什么可行**：SWF 自身是可信的（同源加载、浏览器信任），但它把不可信的 FlashVars 当成代码/HTML 的一部分；Flash 的 `ExternalInterface`/`getURL` 拥有与宿主页面相同的 JS 执行能力，绕过 HTML 转义。
- **影响**：反射/存储型 XSS（取决于参数来源），可窃取 Cookie/会话、发起同源请求；属于 Flash 时代的经典客户端注入。

## 触发条件

- 页面加载存在上述 sink 的 SWF（sIFR、ZeroClipboard 等），且参数来自请求（URL/FlashVars）可控。
- 浏览器仍支持 Flash（旧版浏览器、独立 Flash Player、特定内嵌环境）；现代浏览器已默认禁用 Flash，故主要用于遗留系统/靶场。
- 页面无 CSP 阻断 `javascript:` 导航，或 Flash 以 allowscriptaccess 允许脚本交互。
- 攻击者可修改 `arg01`/`arg02` 等参数。

## 利用步骤

1. 抓取页面，找到 `<object>/<embed>` 的 SWF 地址与 `<param name="FlashVars" value="...">`/URL 查询参数。
2. 用 JPEXS（jpexs-decompiler）反编译 SWF，搜索 `getURL`、`ExternalInterface`、`navigateToURL`，确认哪些参数进入这些 sink。
3. sIFR：构造 `arg01=version&arg02=<a href="javascript:alert(1)">xss</a>`，访问后点击“xss”链接触发。
4. ZeroClipboard：构造 `arg01=id&arg02=\%22))}catch(e){}if(!self.a)self.a=!alert(1)//%26width%26height` 一类 payload（`%26` 编码使 width/height 留在 arg02/FlashVars 内），访问页面触发。
5. 其他 SWF：按反编译结果把 payload 放进对应参数，验证执行。

## PoC

```text
# sIFR getURL
http://target/level19.php?arg01=version&arg02=<a href="javascript:alert(1)">xss</a>

# ZeroClipboard.swf
http://target/level20.php?arg01=id&arg02=\%22))}catch(e){}if(!self.a)self.a=!alert(1)//%26width%26height
```

```text
# 通用 FlashVars 参数注入（事件属性）
arg01=a&arg02=%20onmouseover=alert`1`
```

## 变体与关联

- **变体**：其他 SWF 的 `ExternalInterface.addCallback` 把参数写进 DOM；`navigateToURL(javascript:)`；`allowscriptaccess=always` 时可直接执行。
- **变体**：Flash 文件上传/播放器（如 EXIF viewer）把文件名/元数据写进 HTML。
- **关联**：[[web-generic-xss-filter-bypass-encoding-obfuscation]]（参数被过滤时的编码/双写绕过）、[[web-generic-xss-angularjs-ng-include-src-expression]]（另一类客户端包含/表达式注入）。
- **边界**：现代浏览器禁用 Flash、SWF 已修复（ZeroClipboard 新版不再有该参数注入）、CSP/allowscriptaccess 限制时失效；需 JPEXS 确认具体版本与参数名。

## 检测与防御

- **防御**：移除/替换 Flash 组件（sIFR、ZeroClipboard 旧版），使用纯 JS 实现；无法移除时对 SWF 参数做白名单与转义，设置 `allowscriptaccess=sameDomain` 或 `never`。
- **加固**：CSP 限制 `javascript:` 导航；禁用不必要插件；对上传的 SWF 做安全审核。
- **检测**：页面嵌入 SWF 且参数来自请求；`FlashVars` 含引号/事件属性/`javascript:`；SWF 反编译出现 `getURL`/`ExternalInterface` 与参数直连；旧版 ZeroClipboard 文件名/版本特征。
