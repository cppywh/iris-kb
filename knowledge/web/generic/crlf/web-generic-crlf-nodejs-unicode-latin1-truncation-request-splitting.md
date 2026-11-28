---
id: web-generic-crlf-nodejs-unicode-latin1-truncation-request-splitting
title: Node.js ≤ v8 请求路径 latin1 编码截断高编号 Unicode：把多字节字符截成 \r\n 绕过 CRLF 过滤实现请求拆分
type: scenario
domain: web
path: web/generic/crlf
technique: nodejs-latin1-unicode-truncation-crlf-request-splitting
aliases:
- Node.js Unicode 截断 CRLF
- latin1 截断注入
- Node 请求拆分
- č \r
tags:
- nodejs
- crlf
- unicode
- latin1
- truncation
- http-request-splitting
- ssrf
cve: []
severity: high
confidence: high
status: verified
affected_versions: Node.js v8 及更低版本（Node.js 10 修复，原文标注）
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V740
  verified_at: '2026-11-14T07:51:01+08:00'
  notes: 已对照原文与截图逐项核对：版本边界 Node.js v8 及以下/Node 10 修复与原文一致；latin1 截断机制与图12-13、头注入与图14-15、完整请求拆分与图16 抓包一致；并修正原文表一处错误——Ģ(U+0122) 的 latin1 低字节是 0x22 双引号而非反斜杠，反斜杠需 Ŝ(U+015C)，卡内映射已按低字节核对改正。与 tiny_http/nginx 响应侧及 H2 降级 CRLF 卡的 dedup 边界成立。未验证点：未复跑 PoC，SSRF 落地依赖应用把用户输入拼入 http.get URL path 的前提。
---

## 一句话结论

Node.js v8 及更低版本在把包含高编号 Unicode 字符的请求路径写入 HTTP 请求时默认按 latin1 编码，超出 0xFF 的码点被截断为低字节；由于 `č`(U+010D)、`Ċ`(U+010A) 的低字节正好是 `\r`(0x0d) 与 `\n`(0x0a)，攻击者可在 URL path 中用这些“非控制字符”绕过 Node 对 CR/LF 的百分号编码保护，把换行真正写进请求行，进而注入任意请求头或完整的第二个 HTTP 请求（SSRF 请求拆分，可用于内网文件上传等）。

## 原理

- **Node 的 CRLF 防护**：`http.get()` 等接口会把 URL 中真正的 `\r`、`\n`、空格等控制字符 percent-encode（如 `/ \r\n/WHOAMI` 被写成 `/%0D%0A/WHOAMI`），因此直接 CRLF 注入无效。
- **latin1 截断**：HTTP 请求最终必须以原始字节输出，而 JS 字符串是 Unicode。对无请求体的请求（GET/DELETE），Node 默认用 `latin1`（单字节编码）把路径字符串转成字节，不能表示的高编号码点被截断取最低 8 位：`č`→`\r`(0x0d)、`Ċ`→`\n`(0x0a)、`Ġ`→空格(0x20)、`Ģ`→`"`(0x22)、`ħ`→`'`(0x27)、`Š`→反引号(0x60)、`ġ`→`!`(0x21)。原文表把反斜杠误标为 Ģ，按 latin1 低字节核对 Ģ 实际截断为 `"`，反斜杠需用 Ŝ(U+015C)。
- **绕过为什么成立**：防护发生在 JS 字符串层的“控制字符检测/编码”，而截断发生在之后的字节编码层；检查时 `č` 不是 `\r`，不会被编码，编码时才变成 `\r`，于是 CRLF 进入请求行。这是“校验与使用表示不一致”的典型问题。
- **注入位置**：请求行 `GET <path> HTTP/1.1`。注入头需先用 `ĠHTTP/1.1` 闭合原请求行，再换行写头；注入完整请求需两个 CRLF（`čĊčĊ`）并再构造 `GET / HTTP/1.1` 闭合原请求尾部。
- **版本边界**：该行为在 Node.js 10 修复（路径包含非 ASCII 字符会报错），Node.js v8 及更低版本受影响。

## 触发条件

- 目标使用 Node.js v8 或更低版本（原文标注，Node.js 10 修复）。
- 应用接受用户输入的 Unicode/百分号编码数据，并把它放进 HTTP 请求的 path 中，由 Node 发起请求（典型 SSRF）。
- 请求无请求体（GET/DELETE 等），走 latin1 路径编码。
- 内网目标可被该请求访问，且注入的第二个请求有利用价值（如上传接口）。

## 利用步骤

1. 确认 SSRF 入口把用户输入拼进 Node `http.get()` 的 URL path，且 Node 版本 ≤ v8。
2. 将需要的控制字符替换为高编号 Unicode：`\r`→`č`、`\n`→`Ċ`、空格→`Ġ`，其余字符可保持原文。
3. 验证头注入：`http.get('http://host/ĠHTTP/1.1čĊSet-Cookie:ĠPHPSESSID=whoamičĊtest:')`，在可控服务端看到 `Set-Cookie` 头。
4. 构造完整 POST 请求：把所有换行/空格替换为对应 Unicode 码，前面用 ` HTTP/1.1` 闭合原状态行，后面用 `GET / HTTP/1.1` + `test:` 闭合原请求尾部；对 payload 做 URL 编码（如 `%C4%8D`、`%C4%8A`）送入入口。
5. 内网服务处理注入的 POST（如 multipart 上传），完成 SSRF 到文件上传/RCE 的跳板。

## PoC

```javascript
// 头注入验证（Node v8 及以下）
var http = require("http");
http.get('http://attacker:4000/ĠHTTP/1.1čĊSet-Cookie:ĠPHPSESSID=whoamičĊtest:');
// 服务端收到：
// GET / HTTP/1.1
// Set-Cookie: PHPSESSID=whoami
// test: HTTP/1.1
```

```python
# 生成只替换控制字符的 payload，控制 URL 长度
payload = payload.replace('\r\n', 'čĊ').replace(' ', 'Ġ')
```

```text
字符映射（按 latin1 低字节核对）：
\r -> č (U+010D, %C4%8D)    \n -> Ċ (U+010A, %C4%8A)    空格 -> Ġ (U+0120, %C4%A0)
"  -> Ģ (U+0122, %C4%A2)    '  -> ħ (U+0127, %C4%A7)    `  -> Š (U+0160, %C5%A0)
!  -> ġ (U+0121, %C4%A1)    \  -> Ŝ (U+015C, %C5%9C)
```

## 变体与关联

- 同目标（SSRF 请求拆分）：Python urllib 低版本直接在 URL 中写 CRLF，见 [[web-generic-crlf-python-urllib-status-line-request-splitting-ssrf]]；PHP SoapClient 用 `user_agent` 注入，见 [[web-php-native-class-soapclient-call-ssrf-crlf]]。
- 完整请求构造的收尾技巧相同：闭合原状态行 + 注入第二请求 + 再构造一次 `GET / HTTP/1.1` 闭合原请求尾部。
- 若入口只允许 URL 编码，需把高编号 Unicode 字符的 UTF-8 百分号编码（如 `%C4%8D`）送进去，由应用解码成 JS 字符串后进入 path。

## 检测与防御

- 检测：Node 应用请求日志/代理日志中出现路径含非 ASCII 字符、请求行内出现多个 `HTTP/1.1`、单次 SSRF 触发对内网多个路径/方法的请求；出站请求的目的地与路径与业务不符。
- 修复：升级 Node.js 至 10 及以上；对进入 HTTP 客户端的 URL 做白名单校验并拒绝非 ASCII/控制字符；用 `new URL()` 解析后逐段重建请求路径并强制 percent-encode。
- 加固：SSRF 出站代理做目的地白名单；不要把用户输入拼进请求 path；对请求行做规范化与二次校验。
