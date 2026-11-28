---
id: web-generic-http-smuggling-transfer-encoding-chunked-suffix-waf-bypass
title: 'Transfer-Encoding: chunked,1 畸形分块值绕过 WAF 请求体检测：WAF 不识分块、后端照常 de-chunk，放行 WebLogic wls-wsat XML 攻击载荷'
type: scenario
domain: web
path: web/generic/http-smuggling
technique: transfer-encoding-chunked-suffix-waf-inspection-bypass
aliases:
- chunked,1 绕 WAF
- 畸形 Transfer-Encoding 绕 WAF
- WebLogic wls-wsat 绕 WAF
- chunked 后加任意内容
- TE 值污染
tags:
- waf-bypass
- chunked
- transfer-encoding
- parser-differential
- weblogic
- wls-wsat
- http
cve: []
severity: high
confidence: medium
status: draft
created: '2026-11-16'
updated: '2026-11-16'
---

## 一句话结论

标准 `Transfer-Encoding: chunked` 会被 WAF 正确识别并 de-chunk 后检测请求体，导致 WebLogic wls-wsat 的 XML 反序列化载荷被拦；把 TE 值改成畸形写法 `Transfer-Encoding: chunked,1` 后，WAF 不把它当作合法的 chunked（跳过或回退处理，不再按分块重组检测），而 WebLogic 的解析器仍按 chunked 解码请求体，XML 载荷原样到达 `wls-wsat/CoordinatorPortType` 并执行命令（原文回显 `root`）。

## 原理

- **两端对畸形 TE 值的解析差异**：HTTP 规范中 `Transfer-Encoding` 是编码列表，`chunked` 必须是最后一个；`chunked,1` 不是合法编码序列。WAF 严格校验后判定"不是可识别的 chunked"，于是不按分块重组请求体、或退回其他解析路径，检测覆盖不到 de-chunk 后的内容；WebLogic（及部分容错实现）则取列表中的 `chunked` 作为传输编码，正常解码每个 chunk。
- **载荷藏在 chunk 数据里**：把 wls-wsat 的 SOAP XML（`<soapenv:Envelope>`、`<work:WorkContext>` 内嵌 `java` 序列化/`weblogic.utils.Hex` 类载荷）按 chunked 分帧发送；WAF 看到的是长度前缀与分段字节，无法命中 XML/反序列化特征，后端重组后完整解析。
- **与走私的区别**：这里不追求前后端请求边界错位或投毒下一请求，只利用"WAF 不解码、后端解码"的单请求检测盲区；同一请求仍带 `Content-Length`，WAF 可能只按其长度检查原始 body。
- **为什么是 1**：后缀内容本身无意义，只是让 TE 值不再是干净白名单值；原文用 `chunked,1` 验证 WAF 放行且 WebLogic 执行，`chunked, chunked`、`xchunked` 等变体在其它实现上也可能有效，需按目标两端解析行为测试。
- **危害**：WAF 对 body 型攻击（反序列化 XML、SQLi、命令注入、上传）的整体防线被绕过，等价于 WAF 对分块 body 失效。

## 触发条件

- 前置 WAF/网关对 `Transfer-Encoding` 做严格白名单识别，且对不可识别的 TE 值不做 de-chunk 检测（常见于把该头当作不支持的编码而跳过）。
- 后端中间件（本例 WebLogic wls-wsat）对 `chunked,1` 等畸形值容错，仍按 chunked 解码。
- body 型攻击载荷可通过 chunk 帧发送（`Content-Length` 与分块并存时需按目标行为构造，避免请求被拒）。
- 目标本身存在可利用漏洞（如 wls-wsat 未打补丁）。

## 利用步骤

1. 正常发送 wls-wsat SOAP XML 攻击包，确认被 WAF 拦截（无响应/被重置）。
2. 把请求改为 `Transfer-Encoding: chunked` 分块发送，确认仍被拦（WAF 会重组检测）。
3. 把头部改为 `Transfer-Encoding: chunked,1`（或其它畸形后缀），body 继续按合法 chunk 帧发送。
4. 观察响应出现命令回显（原文 `root`），确认 WAF 未检测、WebLogic 已执行。
5. 成功后替换 XML 中的命令，或按同类思路迁移到其它 body 型攻击。

## PoC

```http
POST /wls-wsat/CoordinatorPortType HTTP/1.1
Host: target
Content-Type: text/xml
Content-Length: <原始长度>
Transfer-Encoding: chunked,1
Connection: close

<十六进制块长度>
<SOAP XML 载荷的一部分>
<十六进制块长度>
<载荷的下一段>
...
0

```

（每个 chunk 形如 `<hex 长度>\r\n<数据>\r\n`，末尾 `0\r\n\r\n`；XML 载荷内容为 wls-wsat 的 WorkContext 反序列化链。）

说明：原文以 Burp 截图显示标准 chunked 被拦（Waiting）、`Transfer-Encoding: chunked,1` 返回 200 且响应 `root`；chunk 分帧由 Burp 插件生成，具体分块方式需按工具与目标实现调整，PoC 未在本机复跑。

## 变体与关联

- 标准 chunked 被 WAF 重组检测时的其它绕过见 [[web-generic-http-smuggling-chunked-waf-body-inspection-bypass]]（WAF 完全不重组）；
- 畸形 TE 值制造前后端解析分歧（走私方向）见 [[web-generic-http-smuggling-te-te-obfuscated-transfer-encoding]]（`xchunked`、`chunked, identity`、重复 TE 头）；
- Weblogic wls-wsat 漏洞本身见 [[web-java-component-weblogic-cve-2020-14882-wls-console-path-traversal-mvel]]、[[web-java-component-weblogic-wls-wsat-jsp-upload-indirect-fetch]]。

## 检测与防御

- 修复：WAF/网关对 `Transfer-Encoding` 做规范化，任何含 `chunked` 的值都按分块解码后再检测；对无法解码的 TE 直接拒绝（400）。
- 中间件：升级 WebLogic、关闭/限制 wls-wsat 端点（删除 `wls-wsat.war`、限制 `/wls-wsat/*` 访问），禁用 SOAP 反序列化。
- 检测：`Transfer-Encoding` 值含逗号/未知 token 的请求；同一来源先发标准 chunked 再换畸形值的行为；wls-wsat 路径访问与 XML 反序列化特征。
