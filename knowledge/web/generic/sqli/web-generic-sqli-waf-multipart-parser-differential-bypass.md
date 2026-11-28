---
id: web-generic-sqli-waf-multipart-parser-differential-bypass
title: WAF multipart 解析差异绕过：Content-Type 切换与 boundary 混淆下的 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: waf-multipart-parser-differential-bypass
aliases:
- multipart 绕过 WAF
- 协议未覆盖绕过
- boundary 边界混淆
- Content-Type 替换绕过
- 多 boundary 定义
tags:
- sqli
- waf-bypass
- multipart
- boundary
- content-type
- parser-differential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V702
  verified_at: '2026-11-13T21:03:51+08:00'
  notes: 已对照原文与全部14张图核对：sqlmap WAF/IPS 提示（图02）、wafw00f（图03）、X-Powered-By anyu.qianxin.com（图04）、阿里云盾405拦截页（图05）、sqli-labs urlencoded 正常请求（图06）、multipart sleep(3) 响应 4,042ms/991bytes（图07）、pikachu 普通 multipart（图08）、boundary=test,test2;boundary=test3 多 boundary 请求回显 root@localhost（图09）。修正：原卡将原文『首个 boundary 分隔符号后加逗号和干扰字符』误解为请求体分隔符写 --test,，已按图09改为 Content-Type 中 boundary=test,test2;boundary=test3（干扰字符在 boundary 参数值内），请求体仍用 --test 分隔；PoC 首个请求去掉截图没有的 ?id=1，Content-Length 改 161。dedup：与 web-generic-sqli-content-type-dual-header-waf-bypass 判定 likely_duplicate，但该既有卡是重复 Content-Type 头（WAF 判上传/Tomcat 取首个 urlencoded），本卡是单 Content-Type 切 multipart + 多 boundary 混淆，构造与方向不同，理由成立，两卡并列。未验证点：原文截图未给出同请求用 urlencoded 时被 WAF 拦截的对照，WAF 绕过结论依赖原文叙述（confidence=medium）；未在本机复跑；原文未标受影响 WAF/组件版本，affected_versions 未设置；frontmatter 无 sources/source_url。
---

## 一句话结论

WAF 检查请求体时依赖自己解析出的 Content-Type 与 multipart boundary，而后端用另一套解析器；把 SQL 注入参数从 `application/x-www-form-urlencoded` 改到 `multipart/form-data` 的 part 中，或在 `boundary=` 后追加逗号/干扰字符并声明多个 boundary，使 WAF 的检测范围与后端实际解析范围不一致，注入 payload 便可绕过 WAF 执行。

## 原理

- WAF 的检测流程是先按 Content-Type 选择解析器、再对解析出的参数做规则匹配。若它只对 `application/x-www-form-urlencoded`（或只对某一种 Content-Type）注册了 SQLi 规则，对 multipart 请求要么不检测、要么只做粗粒度文件上传检查，那么把同一个注入点改为 multipart 提交即可让 payload 不进入 SQLi 检测引擎。
- 后端（PHP/Java 等）按自己的 multipart 解析器读取 part；`Content-Disposition: form-data; name="id"` 中的参数名与 part 正文会作为参数值交给业务，注入照常发生。这是“协议未覆盖”型差异：检测与执行看到的是两份不同的参数视图。
- boundary 混淆是同一类差异的另一种构造：`Content-Type: multipart/form-data; boundary=test,test2;boundary=test3`，在首个 boundary 值后加英文逗号和任意干扰字符，并再增加一个 boundary 参数。WAF 按其规则取 boundary 与分隔符范围，后端按另一套规则取；两者对“哪些字节属于 part 正文”的判定不同，恶意 part 落在 WAF 认为的边界之外、却被后端解析执行。
- 原文演示：sqli-labs Less-9 把 `id` 参数改为 multipart part 提交并放入时间盲注 `and sleep(3)`，响应出现约 4 秒延迟（991 bytes / 4,042 ms），说明后端按 multipart 解析并执行了注入；Pikachu SQL 注入页用 `boundary=test,test2;boundary=test3` 构造提交 `-1 union select 1,user()#`，响应回显 `root@localhost`。

## 触发条件

- 目标前置 WAF/网关，且其请求体检测只覆盖部分 Content-Type（典型是只检查 urlencoded 表单参数），或对 multipart 仅做文件名/内容检查而不做参数级 SQLi 检测。
- 后端支持 multipart/form-data 并会把 part 当作普通参数处理（PHP、Java Servlet、多种框架默认如此）。
- 注入点位于请求体参数中，且换用 multipart 后业务参数名与取值仍能被正确解析。
- boundary 混淆还要求 WAF 与后端对重复 boundary 参数/非法 boundary 字符的取舍规则不同，且后端宽容接受。

## 利用步骤

1. 确认 WAF 存在与拦截范围：正常 urlencoded 请求携带注入 payload 观察是否被拦；再改 multipart 观察是否放行。
2. Content-Type 切换：把 `Content-Type: application/x-www-form-urlencoded` 改为 `multipart/form-data; boundary=----test`，请求体按 multipart 格式写入：
   ```
   ------test
   Content-Disposition: form-data; name="id"

   -1 union select 1,user()#
   ------test--
   ```
   观察页面回显/时间延迟，确认后端解析执行。
3. boundary 混淆：把 Content-Type 改为 `multipart/form-data; boundary=test,test2;boundary=test3`——即在首个 boundary 值 `test` 后加英文逗号与干扰字符 `test2`，再追加一个 `boundary=test3` 参数；请求体分隔符仍写后端实际采用的 `--test`（与原文截图一致）。WAF 按 `test,test2`（或 `test3`）取边界、后端按 `test` 切分，使恶意 part 落在 WAF 检测范围之外。
4. 用时间盲注/报错/联合查询确认最终危害（数据回显或延迟）。
5. 若被拦，叠加既有变体（重复 Content-Type 头、Content-Type 大小写/空白变形、JSON/XML 替换）继续试探。

## PoC

```http
POST /sqli-labs/Less-9/ HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----test
Content-Length: 161
Connection: close

------test
Content-Disposition: form-data; name="id"

-1' and sleep(3)#
------test--
```

```http
POST /pikachu/vul/sqli/sqli_id.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=test,test2;boundary=test3
Content-Length: 161
Connection: close

--test
Content-Disposition: form-data; name="id"

-1 union select 1,user()#
--test--
```

```text
# WAF 视角：只按 urlencoded 检测 / 按首个 boundary 切分，恶意 part 不在检测范围
# 后端视角：按 multipart 解析出 id 参数，SQL 注入执行（时间延迟或回显 root@localhost）
```

## 变体与关联

- 变体：重复 `Content-Type` 头让 WAF 判为文件上传、Tomcat 按第一个头解析表单（见关联卡），方向相反但同属 Content-Type 解析差异。
- 变体：boundary 前后加空格/引号/多余参数、part 头大小写与换行差异，均可能造成 WAF 与后端切分不一致。
- 变体：同一思路可换 JSON/XML Content-Type 或换 XSS/命令注入 payload。
- 关联：[[web-generic-sqli-content-type-dual-header-waf-bypass]]（重复 Content-Type 头的同类解析差异）、[[web-generic-sqli-http-header-injection]]（GET/POST 参数之外的注入点）、[[web-generic-http-smuggling]] 目录下的请求体编码/分块绕过卡。
- 边界：WAF 对 multipart 也执行参数级检测、严格校验 boundary 语法或与后端共用解析库时失效；后端不接受 multipart 参数或业务只读 urlencoded 时也不成立。

## 检测与防御

- 检测：同一接口出现 urlencoded 与 multipart 混用；Content-Type 中 boundary 含逗号/分号/重复参数；multipart part 的 name 对应业务参数且值为注入 payload；WAF 放行但后端出现 SQL 错误或异常延迟。
- 防御：WAF 使用与后端一致的解析器并覆盖所有 Content-Type（含 multipart 参数级检测）；拒绝非法/重复 boundary；严格校验 Content-Type 语法；根本防御仍是参数化查询。
