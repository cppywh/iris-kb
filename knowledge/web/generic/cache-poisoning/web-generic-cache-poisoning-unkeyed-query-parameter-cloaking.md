---
id: web-generic-cache-poisoning-unkeyed-query-parameter-cloaking
title: 未键查询串/未键查询参数缓存投毒与参数隐藏：utm_content 不进缓存键，用「;」分隔符解析差异让缓存键与后端取值不一致
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: web-cache-poisoning-unkeyed-query-string-parameter-cloaking
aliases:
- 未键查询串缓存投毒
- 未键查询参数缓存投毒
- 参数隐藏
- Parameter Cloaking
- utm_content 缓存投毒
- 缓存与后端参数解析不一致
tags:
- web
- cache-poisoning
- unkeyed-query
- parameter-pollution
- parameter-cloaking
- reflected-xss
- cdn
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V818
  verified_at: '2026-11-15T14:20:02+08:00'
  notes: 已对照原文 2.5-2.7 与图片核对：未键查询串（?test=test1234 仍 X-Cache hit；postId=5'> <script>alert(1)</script> 反射执行）、未键参数 utm_content（?abc 改值 miss，Param Miner Guess GET parameters 命中 utm_content；/?utm_content='/></script><script>alert(1)</script> 投毒成功）、参数隐藏（callback=setCountryCookie;callback=alert(1) 因缓存把分号段算入 callback 值而 miss；callback=setCountryCookie&utm_content=asd;callback=alert(1) 得 alert(1) 响应并通关）均与截图一致。已修正：原文『命中说明参数是键』的 hit/miss 解读写反，改为改值后仍 hit 说明参数未键；PoC 的未键查询串载荷改为原文实测的 postId 反射形式并补 utm_content 投毒式（staging 与 knowledge 同步）。dedup 均 related/new，dup-scan 无 pair。
---

## 一句话结论

缓存层与后端对查询串的解析规则可能不一致：缓存键要么完全不包含查询串，要么排除某个特定参数（如 `utm_content`），要么把 `;` 整段算作前一个参数的值；而后端仍会用被排除/被隐藏的参数生成响应。攻击者可让「缓存键部分与正常用户完全一致」、同时「后端实际取到的参数是 XSS 载荷」，从而把恶意响应写进正常用户会命中的缓存条目。

## 原理

- **未键查询串**：缓存对 `/path?任意查询串` 一律按 `/path` 缓存（查询串不进键）。页面存在反射参数（原文实测 `?postId=5'> <script>alert(1)</script>` 会原样出现在响应 HTML/canonical 链接中）时，攻击者请求该 URL，缓存把含脚本的响应存为 `/` 的条目，之后所有访问主页的用户都会执行。测试时先加随机参数（如 `?test=test1234`）确认「参数改变仍命中主页缓存」（`X-Cache: hit`）。
- **未键查询参数**：缓存键包含大部分查询参数，但从缓存键中排除了特定参数（实验室中为 `utm_content`，因为站点把 UTM 类参数视为实时日志用途、不参与缓存）。诊断方法：先用 `?abc=123` 与改动该参数值的请求对比 `X-Cache`，改值后仍 hit 说明该参数不参与缓存键，变为 miss 则说明参数进入了缓存键（注意 `Cache-Control: no-cache` 也会造成 miss，需结合响应内容判断）；随后用 Param Miner 的 `Guess GET parameters` 爆破出被排除的参数名。投毒请求用被排除参数承载载荷，其余参与缓存的参数保持与正常用户一致。
- **参数隐藏（分隔符解析差异）**：缓存与后端对 `;` 分隔符的解析不同。请求 `?callback=setCountryCookie;callback=alert(1)` 中，缓存把分号后的内容算作第一个 `callback` 的值，导致缓存键中的 callback 值变成 `setCountryCookie;callback=alert(1)`，与正常用户的 `setCountryCookie` 不同，无法命中；而请求 `?callback=setCountryCookie&utm_content=asd;callback=alert(1)` 中，缓存键里的 `callback` 仍是 `setCountryCookie`（正常用户值），分号及后面的 `callback=alert(1)` 被缓存算在未键参数 `utm_content` 的值里；后端却把 `;` 当参数分隔符，解析出第二个 `callback=alert(1)` 并以后者覆盖，响应中执行 `alert(1)`。缓存键匹配正常用户 + 后端取到载荷 = 投毒成功。
- **为什么成立**：这是缓存键计算与后端参数解析两套实现的不一致（parser differential）。任何「缓存与后端对同一 URL 的语义理解不同」的地方都可能被用来分离「用户命中键」与「后端实际输入」。

## 触发条件

- 存在缓存层，且响应会缓存页面（可看到 `X-Cache`/`Age`）。
- 页面有查询参数被反射进 HTML/JS（反射型 XSS 面）。
- 缓存键的构成与后端参数解析存在差异：查询串整体未键、特定参数被排除、或分隔符（`;`/`&`/`,`）处理不同。
- 受害者会访问可被投毒的 URL（主页等公共页面）。

## 利用步骤

1. 确认缓存存在与反射参数：请求 `/?test=123` 看响应是否回显，并加随机串观察 `X-Cache`。
2. 判断查询串是否未键：改参数值后再次请求，若仍命中同一缓存条目（`X-Cache: hit`），说明查询串不在键中。
3. 若查询串参与键，则用 Param Miner `Guess GET parameters` 爆破被排除的参数名（如 `utm_content`），或手工测试 `;` 等分隔符导致的解析差异。
4. 构造投毒请求：
   - 未键查询串：`GET /?postId=5'> <script>alert(1)</script>`（实际发送时浏览器/工具会做 URL 编码）；
   - 未键参数：`GET /?utm_content='/></script><script>alert(1)</script>`；
   - 参数隐藏：`GET /js/geolocate.js?callback=setCountryCookie&utm_content=asd;callback=alert(1)`；
5. 确认写入缓存（miss→hit），等待受害者访问并命中恶意响应。

## PoC

```http
# 未键查询串：先确认改动查询参数仍命中主页缓存
GET /?test=test1234 HTTP/1.1
Host: target.com
# 响应 200，Cache-Control: max-age=35，X-Cache: hit（查询串不参与缓存键）

# 投毒：反射参数 postId 的响应成为主页缓存条目
GET /?postId=5'> <script>alert(1)</script> HTTP/1.1
Host: target.com
# 响应中出现 <script>alert(1)</script>，之后访问 / 的用户命中毒化缓存

# 未键参数 + 参数隐藏：缓存键 callback 与用户一致，后端取第二个 callback
GET /js/geolocate.js?callback=setCountryCookie&utm_content=asd;callback=alert(1) HTTP/1.1
Host: target.com
# 后端响应：alert(1)({ "country":"United Kingdom" ... })
```

## 变体与关联

- 同族非缓存键（标头/Cookie）投毒见 [[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]；多标头重定向版本见 [[web-generic-cache-poisoning-multi-header-scheme-host-redirect-js]]；UA 参与键的定向投毒见 [[web-generic-cache-poisoning-targeted-ua-cache-key-harvest]]。
- 缓存与源站 URL 归一化差异（缓存欺骗类）见 [[web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch]]，本质同样是 parser differential。
- 参数污染（HPP）本身也常用于鉴权/逻辑绕过，可与本卡的缓存投毒组合。

## 检测与防御

- 缓存层：缓存键计算与后端解析使用同一套 URL/参数解析实现；不要把查询串整体排除；对含 `;`、重复参数、未知参数的请求不缓存或规范化后再缓存。
- 应用层：对反射参数做 HTML/JS 编码；不要按「最后一个同名参数生效」的方式直接输出；限制 UTM 等参数的使用范围（不用于响应渲染）。
- 检测：缓存中出现带脚本的响应；同一 URL 的请求参数中包含 `;` 与重复参数、`utm_` 前缀参数异常携带 HTML/JS 内容。
