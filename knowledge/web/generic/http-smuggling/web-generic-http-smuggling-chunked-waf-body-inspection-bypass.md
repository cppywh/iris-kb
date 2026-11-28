---
id: web-generic-http-smuggling-chunked-waf-body-inspection-bypass
title: 'Transfer-Encoding: chunked 分块传输绕过 WAF 请求体检测：SQLi 载荷藏进 chunk 数据'
type: scenario
domain: web
path: web/generic/http-smuggling
technique: chunked-transfer-encoding-waf-body-bypass
aliases:
- 分块传输绕过 WAF
- chunked 绕 WAF
- Transfer-Encoding chunked payload
- Burp Chunked coding converter
tags:
- waf-bypass
- chunked
- transfer-encoding
- parser-differential
- sqli
- http
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V702
  verified_at: '2026-11-13T21:03:53+08:00'
  notes: '已对照原文与全部14张图核对：正常请求被阿里云盾拦截（图10）、关闭 Burp Update Content-Length（图11）、keep-alive 追加第二请求（图12）、Burp Chunked coding converter 插件菜单（图13）、Transfer-Encoding: chunked 分块请求回显 root@localhost（图14）均与原文一致。修正：原 PoC 的 chunk 帧不合法（1/i、2/d=、1/-、1/2、'' u'' 无法重组也无法解析），已替换为可自洽重组为 id=-1 union select 1,user()# 的合法分块示例（关键字拆到 un/ion、sel/ect 两个 chunk）；原理中『证明 WAF 未拦住』改为『说明该 chunked 请求未被前置检测拦住』并注明原文缺非 chunked 对照截图。dedup 仅自匹配，related 的 Content-Encoding 卡为压缩请求体、CL.TE/TE.TE 卡为请求边界走私，均非同链。未验证点：未在本机复跑；原文未标受影响 WAF/组件版本，affected_versions 未设置；frontmatter 无 sources/source_url。'
---

## 一句话结论

WAF 不对 `Transfer-Encoding: chunked` 的请求体做重组/检测（或只检查原始 chunk 帧），而后端会先 de-chunk 再解析参数；把 SQL 注入等 payload 放进 chunk 数据里发送，WAF 看到的是被长度前缀切碎的字节，后端还原后正常执行，从而实现请求体检测绕过。

## 原理

- `Transfer-Encoding: chunked` 允许把请求体拆成 `<十六进制长度>\r\n<数据>\r\n` 的块，以 `0\r\n\r\n` 结束。合规的接收方必须先 de-chunk 得到完整 body，再交给上层解析参数。
- WAF 与后端的解码能力不一致：部分 WAF 只对明文 body 做规则匹配，不支持或未实现 chunked 重组；即使支持，也可能按原始 chunk 帧逐段检查，无法匹配被拆分到多个 chunk 的 payload。后端（如 PHP/Apache、Tomcat 等）会按 RFC 重组后交给业务，payload 完整出现并执行。
- 原文演示：在 Pikachu SQL 注入页把正常请求改为 chunked（Burp 安装 Chunked coding converter 插件自动编码），把 `-1 union select 1,user()#` 等注入内容分块发送，响应回显 `root@localhost`，说明该 chunked 请求未被前置检测拦住且后端 de-chunk 后执行了注入（原文未给出同请求非 chunked 时被拦截的对照截图）。
- 该手法与 Content-Encoding 压缩请求体绕过同属“WAF 不解码、后端解码”的请求体编码差异；与 CL.TE/TE.TE 走私不同，它不依赖前后端请求边界错位，只利用单请求 body 编码的检测盲区。

## 触发条件

- 目标前置 WAF/网关，且未对 `Transfer-Encoding: chunked` 请求体做完整重组与参数级检测。
- 后端/中间件支持并正确 de-chunk 请求体（大多数 Java/PHP/Node 栈默认支持）。
- 注入点位于请求体参数，chunked 编码后业务仍能解析出参数名与值。
- 请求中不要同时出现冲突的 `Content-Length`（或按目标行为处理），否则可能被拒或产生边界歧义。

## 利用步骤

1. 确认 WAF 存在：正常请求携带注入 payload 被拦截。
2. 在 Burp 中安装 Chunked coding converter 插件（或手工构造），把请求体改为 `Transfer-Encoding: chunked`，如把参数 `id=-1 union select 1,user()#` 切成多个 chunk。
3. 发送请求，观察 WAF 是否放行、后端是否返回注入结果（回显/报错/时间延迟）。
4. 若 WAF 会重组 chunked 但按原始帧匹配，可把关键字拆到不同 chunk（如 `un`/`ion se`/`lect`），利用重组后拼接执行。
5. 确认最终危害后，可把同一手法套用到 XSS、命令注入、反序列化等 body 型攻击。

## PoC

```http
POST /pikachu/vul/sqli/sqli_id.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked
Connection: close

5
id=-1
1
 
2
un
3
ion
1
 
3
sel
3
ect
a
 1,user()#
0

```

```text
# 等价 body：id=-1 union select 1,user()#
# WAF 视角：chunk 帧被长度前缀切碎，规则匹配不到完整 payload
# 后端视角：de-chunk 后得到完整参数，SQL 注入执行（回显 root@localhost）
```

## 变体与关联

- 变体：把 payload 拆到多个 chunk，规避按 chunk 帧做关键字匹配的 WAF；chunk 扩展字段（`;ext=val`）也可用于混淆。
- 变体：chunked 与 `Content-Encoding: gzip` 叠加，进一步降低 WAF 解码覆盖率。
- 关联：[[web-generic-http-smuggling-content-encoding-request-body-waf-bypass]]（压缩请求体的同类编码差异绕过）、[[web-generic-http-smuggling-cl-te-basic-chunk-prefix]] 与 [[web-generic-http-smuggling-te-te-obfuscated-transfer-encoding]]（chunked 导致的请求边界走私）、[[web-generic-sqli-waf-multipart-parser-differential-bypass]]（multipart 解析差异绕过）。
- 边界：WAF 完整实现 de-chunk 并对重组后的 body 做参数级检测、或网关直接拒绝 chunked 请求时失效；后端不支持 chunked 时不成立。

## 检测与防御

- 检测：`Transfer-Encoding: chunked` 且 chunk 数据中出现 SQL/命令/XSS 关键字片段；同一来源大量非常规 chunk 尺寸；WAF 放行而后端出现 SQL 错误、延迟或异常响应。
- 防御：WAF/网关在检测前统一 de-chunk 并对重组 body 做参数解析；对不支持 chunked 的业务直接拒绝该编码；保持 WAF 与后端解析器一致；根本防御仍是参数化查询与输入校验。
