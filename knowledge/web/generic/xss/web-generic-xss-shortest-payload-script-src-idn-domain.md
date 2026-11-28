---
id: web-generic-xss-shortest-payload-script-src-idn-domain
title: 存储型 XSS 长度受限时的最短 payload：<script/src=//⑭.₨> 斜杠分隔无闭合标签 + 协议相对 IDN 短域名加载外部 JS
type: scenario
domain: web
path: web/generic/xss
technique: shortest-xss-payload-idn-script-src
aliases:
- 最短 XSS payload
- 18 字符 XSS
- script/src 无空格
- 协议相对 URL 加载外部 JS
- IDN 域名缩短 XSS
- 数据库长度限制 XSS 绕过
tags:
- xss
- stored-xss
- payload-construction
- idn
- script-src
- length-limit
- bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V756
  verified_at: '2026-11-14T13:51:08+08:00'
  notes: 已对照原文与全部29张图核对：图21 proCode varchar(20)、图22 引用推文 Shortest XSS in MS Edge、图23 供应商编码输入框 payload、图24 列表页刷新弹窗，与卡片链路一致。重要修正：原文明确 payload 为 <script/src=//⑭.₨>，其中 ₨ 为印度卢比符号 U+20A8（兼容分解 Rs，单字符，全文截图里字形渲染为「Rs」），原卡标题/正文误写成两个 ASCII 字符 Rs 会导致 19 字符且原理表述不准，已改为 ₨ 并补充 U+246D→14、U+20A8→Rs→rs 的兼容映射说明（staging 与知识卡、cards.json 同步）。dedup 唯一 duplicate 为卡片自身，dup-scan 无涉及 pair；2 条 wikilink 目标均存在。未验证点：未实测浏览器 IDNA 归一化与 14.rs 脚本执行，按原文与公开推文记录。
---

## 一句话结论

当存储型 XSS 的落库字段受数据库列长度限制（如 `varchar(20)`）、常规 `<script>alert(1)</script>` 超长被截断时，可用 18 字符的 `<script/src=//⑭.₨>`：用 `/` 分隔标签与属性、省略空格与闭合标签、以协议相对 URL 指向经 IDNA 归一化的短域名 `14.rs`（⑭ U+246D 兼容映射为 `14`、`₨` U+20A8 兼容映射为 `Rs` 并小写为 `.rs`），浏览器加载该域的外部 JS 即可执行；长度限制不是安全边界，字符数达标不代表不能 XSS。

## 原理

- **标签语法压缩**：HTML 解析器允许 `/` 作为标签名与属性的分隔符（`<script/src=...>` 与 `<script src=...>` 等价），且 `<script src>` 不需要闭合标签就能发起外部脚本加载并执行；因此去掉空格与 `</script>` 可显著缩短 payload。
- **协议相对 URL**：`//host` 形式省略 `http:`/`https:`，浏览器按当前页面协议补全，再省 5-6 个字符。
- **IDN/兼容字符缩短域名**：浏览器在解析主机名时按 IDNA/UTS46 做映射与归一化。`⑭`（U+246D，CIRCLED DIGIT FOURTEEN）具有兼容分解，会被归一化为 `14`；`₨`（U+20A8，RUPEE SIGN，字形约为「Rs」）同样具有兼容分解，先映射为 `Rs` 再按域名大小写不敏感小写为 `rs`。于是域名 `⑭.₨` 实际解析为 `14.rs`（塞尔维亚国家顶级域下的公开 XSS 测试域名，其页面脚本会执行 alert 一类动作）。这些是 1 个 Unicode 字符而非多个 ASCII 字符，使整体恰好 18 个字符，能塞进 `varchar(20)` 列。
- **为什么绕过长度防御**：应用的 `if (length <= 20)` 与数据库 `varchar(20)` 都按「字符」计，而后端的 WAF/过滤往往只识别明文 `<script>`/`onerror` 等特征；`<script/src=` 依然被浏览器识别为 script 标签，外部 JS 的 URL 在浏览器端才被归一化。长度限制只防止了「长 payload」，没有防止「短而有效」的 payload。
- **外部依赖**：该 payload 依赖受害浏览器能访问对应短域名且该域提供可执行脚本；攻击者实战中可使用自建短域名，或结合 IDN 技巧进一步压缩。若目标有严格 CSP（`script-src` 白名单不含该域），外部脚本会被拦截，需换内联短 payload 载体。

## 触发条件

- 存在存储型 XSS：用户输入写入数据库并在列表/详情页未编码输出到 HTML。
- 目标字段有长度限制（如 `varchar(20)`/`varchar(10)`），常规 payload 被数据库截断或后端校验拒绝。
- 受害浏览器可访问协议相对 URL 指向的短域名（原文利用公开的 `14.rs`），且 CSP 未禁止外部 script 源。
- 输出位置处于 HTML 上下文（不是属性内部或 JS 字符串内部），否则需要不同的短 payload 构造。

## 利用步骤

1. 定位存储点与输出点，确认落库字段类型与长度（如供应商编码 `varchar(20)`）。
2. 统计常规 payload 长度，确认会被截断/拒绝；改选「无空格、无闭合标签、协议相对、短域名」的构造。
3. 提交 `<script/src=//⑭.₨>`（18 字符）等短 payload 入库。
4. 触发列表/详情页加载，浏览器把 `⑭.₨` 归一化为 `14.rs` 并加载其脚本，脚本执行（原文用公开测试域名弹出 alert，证明执行）。
5. 实战中把域名替换为攻击者可控的短域名/IDN 变体，脚本内容改为读取 Cookie/发起请求等操作；若域名长度超标，可继续使用 Unicode 兼容字符或换用 `<svg/onload=...>` 等短载体。

## PoC

```text
# 共 18 个字符（满足 varchar(20)）
<script/src=//⑭.₨>
         |  |   |
         |  |   +-- 域名：⑭(U+246D)→14，₨(U+20A8)→Rs→rs，实际解析 14.rs
         |  +------ 协议相对 URL，按当前页面协议补全
         +--------- "/" 作 tag/属性分隔，省略空格与 </script>

# 落库（供应商编码字段，varchar(20)）后访问供应商列表，alert 触发
```

原文在 smbms 的供应商新增接口把该 payload 写入 `proCode`（`varchar(20)`）字段，刷新供应商查询页面即触发；所引用的公开记录为「MS Edge 中最短 XSS payload」，说明该构造在主流浏览器可用（不同浏览器对 IDN 归一化的具体映射可能略有差异，需以目标浏览器实测为准）。

## 变体与关联

- **更短载体**：`<svg/onload=alert(1)>` 等事件型载体在禁止外部脚本的 CSP 下仍可能工作；纯内联短 payload 不依赖外域。
- **域名字符压缩**：利用 IDNA 兼容映射字符（如带圈数字、全角字符）与大小写不敏感 TLD 缩短主机名；也可用 `//x.ss` 一类短域名。
- **协议相对 URL 复用**：任何允许设置 `src`/`href` 的载体都可使用 `//host` 省去 scheme 字符。
- **关联**：`[[web-generic-xss-scriptless-execution-vectors]]`（事件处理器与 javascript: 载体）、`[[web-generic-xss-request-header-html-attribute-breakout]]`（属性闭合短 payload）、库内各存储型 XSS 卡（本卡聚焦长度受限时的 payload 构造）。
- **长度限制的其他绕过**：若数据库截断发生在 payload 中间，可构造截断后仍有效的片段（如恰好闭合的标签/注释）；插入点有多个字段时可把 payload 拆分到多个字段拼接。

## 检测与防御

- 检测：存储内容中出现 `<script/src=`、`//` 协议相对 URL、含 Unicode 兼容字符/带圈数字的域名等特征；外部脚本请求指向的域名与业务无关；同一字段历史值与新值长度接近列上限且包含标签字符。
- 防御：输出编码/白名单 sanitizer 是根本（HTML 实体编码 `<`、`>`、引号等），不要依赖长度限制或关键字黑名单；数据库列长度只能当数据完整性约束。
- 防御：部署 CSP `script-src` 白名单（禁止任意外部域与内联脚本），可阻断外部短域名脚本与内联事件；对用户可控的富文本做服务端净化。
- 防御：对外链脚本、`script` 标签注入做 RASP/WAF 规则，但需覆盖无空格/斜杠分隔、协议相对、IDN 等变体。
