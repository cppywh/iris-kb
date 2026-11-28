---
id: web-generic-xss-document-write-script-src-param-jsonp
title: document.write 拼接 script src 的 URL 参数注入：两参数分别控制路径与查询，加载同站 callback 回显端点执行任意 JS（xsstest5）
type: scenario
domain: web
path: web/generic/xss
technique: dom-script-src-url-param-jsonp
aliases:
- xsstest5
- document.write script src 注入
- uin pn 参数注入
- 路径 con 加载同站脚本
- user.php callback 回显
- script src URL 参数可控
tags:
- xss
- dom-xss
- document-write
- script-src
- url-parameter
- jsonp
- jquery
- path-control
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V808
  verified_at: '2026-11-15T09:36:10+08:00'
  notes: 已对照原文与24张截图核对：xsstest5 index.html 的 uin/pn 拼接 document.write script src、index.js Tjs_Get（去%、HtmlEncode 注释掉）、user.php text/javascript 回显 callback、利用 URL ?uin=test/xsstest5/user.php&pn=callback=alert(1) 弹窗均一致；orguin<=0 用非数字绕过成立。dedup 仅 related；dup-scan 无涉及 pair。原文未涉及版本，未设 versions。本库未复跑。
---

## 一句话结论

页面用 `document.write` 把 URL 参数拼成 `<script src="http://host/'+uin+'?'+pn+'">`，两个参数分别控制脚本路径与查询串；攻击者让 `uin` 指向同站一个把 `callback` 参数原样输出的 `text/javascript` 端点（如 `user.php`），`pn` 填 `callback=alert(1)`，即可让页面加载并执行任意 JS；`orguin<=0` 的跳转检查用非数字值（NaN）即可绕过。

## 原理

- **源头**：`index.html` 的脚本取两个参数：
  - `var orguin = $.Tjs_Get('uin');`
  - `var pagenum = $.Tjs_Get('pn');`
  - `if (orguin<=0) window.location="./user.php?callback=Give me xss bypass~";`
  - `document.write('<script type="text/javascript" src="http://px1624.sinaapp.com/'+orguin+'?'+pagenum+'"></script>');`
  `uin` 被拼进路径、`pn` 被拼进查询串，二者都来自 URL，未做白名单或编码。
- **参数解析实现**：`index.js` 的 `$.Tjs_Get(name)` 从 `location.hash`（无 `#` 时取 `location.search`）按 `&` 拆分 `name=value`，返回原始值；示例中会先 `replace(/%/g,"")` 去掉百分号，HTML 编码那行被注释掉，因此 `uin`/`pn` 的内容基本原样进入 `document.write`。
- **绕过 `orguin<=0`**：`orguin` 为非数字字符串时，JS 的 `<=` 会把两侧转数字得 NaN，比较结果为 false，不执行跳转；因此路径注入值可自由填写。
- **为什么能执行**：`document.write` 生成的是真正的 `<script src>` 标签，浏览器按其 `src` 加载并以脚本执行响应内容；同站 `user.php` 的实现是 `header("Content-Type:text/javascript"); echo $_GET['callback'];`，`callback=alert(1)` 使响应体直接为 `alert(1)`，于是以该页面的同源身份执行任意 JS。
- **与普通反射 XSS 的区别**：注入不落在 HTML 文本里，而是改变了页面自己生成的脚本来源 URL；即使页面没有可见的输入回显点，只要脚本 URL 由参数拼接，就存在同类 sink。
- **陷阱**：直接访问 `index.html` 可能被跳转到 `user.php?callback=...`（该页本身只是演示回调回显），若只盯着跳转后的页面测试会看不到真正的 `document.write` 代码；应先查看 `index.html` 与 `index.js` 源码。

## 触发条件

- 前端把 URL 参数（路径段、查询串或整个 URL）拼进 `document.write`/`innerHTML` 生成的 `<script src>`，且无白名单、无编码。
- 存在可用的脚本内容回显点：同站 `text/javascript` + 回显 `callback` 的 JSONP 类接口、上传后可直接访问的文件、或其他能返回攻击者可控 JS 的端点。
- 页面有类似 `orguin<=0` 的“合理性”检查时，用非数字值或可比较的字符串绕过（如 NaN 比较为 false）。
- 浏览器端未用 CSP `script-src` 白名单/`nonce` 禁止这些来源（本例为同源，不受影响）。

## 利用步骤

1. 访问 `index.html`（绕过 `user.php` 跳转陷阱），查看生成 script 标签的 JS 与参数名（`uin`、`pn`）。
2. 阅读 `index.js` 的 `$.Tjs_Get`，确认参数从 hash 还是 search 读取、分隔符、是否做过 `%` 删除/编码。
3. 在站内找脚本内容回显端点：用 `?callback=alert(1)` 请求候选端点，确认响应 `Content-Type` 为 JS 且内容为 `alert(1)`（本例为 `user.php`）。
4. 构造 `?uin=<路径到该端点>&pn=callback=alert(1)`，`uin` 用非数字值绕过 `<=0` 跳转；页面 `document.write` 出的 script src 即为 `http://host/<uin>?callback=alert(1)`。
5. 打开页面验证弹窗；真实场景中把 `alert(1)` 换成外带 Cookie/DOM 数据的 JS，或加载更长 payload；若 callback 有长度限制，可拆分为多个 script 或借 hash/其他参数分片。

## PoC

```text
# 页面：xsstest5/index.html
# <script src> 由两个 URL 参数拼接
var orguin = $.Tjs_Get('uin');
var pagenum= $.Tjs_Get('pn');
if(orguin<=0) window.location="./user.php?callback=Give me xss bypass~";
document.write('<script type="text/javascript" src="http://host/'+orguin+'?'+pagenum+'"></script>');

# 同站脚本回显端点 user.php
<?php
header("Content-Type:text/javascript");
echo $_GET['callback'];
?>

# 利用 URL：uin 指定端点路径（非数字绕过 <=0），pn 提供 callback 脚本
http://px1624.sinaapp.com/test/xsstest5/?uin=test/xsstest5/user.php&pn=callback=alert(1)
```

页面最终生成 `<script src="http://px1624.sinaapp.com/test/xsstest5/user.php?callback=alert(1)">`，浏览器执行 `alert(1)`。原文截图验证成功，本库未复跑。

## 变体与关联

- **参数位置变体**：`uin` 也可用 `../` 做路径穿越指向更上层的回显端点；若参数以 `&` 分隔，payload 内不能再含 `&`，可把内容放到 hash 或用 `%26`（若过滤器不删 `%`）。
- **sink 变体**：除 `document.write` 外，`script.src` 赋值、`innerHTML` 插入 `<script>`、`import()`/动态模块加载等只要 URL 可控，都可套用“指向可控 JS 端点”的思路。
- **过滤变体**：本例 xsstest6 另加了 `%` 与问号过滤，需用 U+2028 截断正则绕过，见 [[web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass]]（同一页面家族的下一题）。
- **同源回调绕过 CSP**：CSP `script-src 'self'` 下同样可用同源 JSONP 回调执行任意 JS，见 [[web-generic-xss-csp-self-jsonp-callback-bypass]]；本卡不依赖 CSP 场景，重点是参数直接控制脚本 src。
- **关联**：[[web-generic-xss-shortest-payload-script-src-idn-domain]]（伪装成合法域名的 script src）；[[web-generic-xss-jsonp-callback-html-content-type-reflected-xss]]（callback 反射成 HTML 的另一分支）。

## 检测与防御

- **修复**：不要用 URL 参数拼接 script src；用固定映射表（参数名 → 预定义脚本 URL）或把路径段当作有限枚举值校验；对 `uin` 强制整数/白名单。
- **回调端点治理**：JSONP/回调接口只接受合法的 JS 标识符（正则 `^[A-Za-z_$][\w$]*$`），不原样 `echo` 任意 JS；响应加 `X-Content-Type-Options: nosniff`，逐步迁移到 JSON + CORS。
- **CSP 纵深**：使用 `script-src` 白名单 + nonce/hash，避免同源可控脚本被当作合法脚本执行。
- **检测**：前端代码搜索 `document.write`/`.innerHTML` 中拼接 `script` 与 URL 参数的片段；访问日志中出现 `uin=...user.php&pn=callback=`、参数值含 `://`、`alert(`、`callback=`、`../` 的请求；同站 JSONP 端点收到非标识符 callback 值的请求。
- **审计**：所有接收 URL 参数并参与 `script src` 构造的页面都应视为 DOM XSS 候选，逐项确认参数是否可被外部控制。
