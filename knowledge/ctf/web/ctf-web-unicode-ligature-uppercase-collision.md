---
id: ctf-web-unicode-ligature-uppercase-collision
title: CTF 字面比较与大写折叠不一致：连字 ﬂ(U+FB02) 大写展开为 FL，ﬂag 同时满足 !=flag 且 upper()==FLAG
type: scenario
domain: ctf
path: ctf/web
technique: unicode-ligature-uppercase-collision
aliases:
- 字符串大写工具
- ﬂag
- U+FB02
- 连字大写展开
- Unicode 大写碰撞
tags:
- ctf
- web
- unicode
- casefold
- normalization
- compare-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:26+08:00'
  notes: 已对照原文与img28核对：输入ﬂag（U+FB02+ag）得flag{badunic0debadbad_11048a95da}；本地Python复核 'ﬂag'.upper()=='FLAG'、'ﬂag'!='flag'、NFKC归一为flag；修正开尔文符号描述。与web-generic-auth-unicode-casefold-login-upper-lower-conflict（ſ 1→1）为不同折叠形态，不合并。未复跑目标。
---

## 一句话结论

当校验是「输入字面上不等于 `flag`，但转成大写后等于 `FLAG` 就给 flag」时，可利用 Unicode 大小写映射不是一一对应、且个别字符大写后会展开成多个字母：连字 `ﬂ`（U+FB02 LATIN SMALL LIGATURE FL）的 `toUpperCase()` 结果是 `FL` 两个字符，因此输入 `ﬂag` 原文不等于 `flag`，大写后恰好是 `FLAG`。

## 原理

- **Unicode 大写映射可一对多**：多数拉丁字母是一对一（a→A），但兼容连字字符在上层映射（full case mapping）下会展开：U+FB00 `ﬀ`→`FF`、U+FB01 `ﬁ`→`FI`、U+FB02 `ﬂ`→`FL`、U+FB03 `ﬃ`→`FFI`、U+FB04 `ﬄ`→`FFL`、U+FB05/06 `ﬅ/ﬆ`→`ST`。Python 的 `str.upper()` 执行的就是全量大小写映射。
- **两条件同时成立**：`'ﬂag' != 'flag'` 为真（第一个字符是不同的码点，且长度也不同）；`'ﬂag'.upper() == 'FLAG'` 为真（ﬂ→FL，后接 ag）。代码作者假设「大写后等于 FLAG」蕴含「原值就是 flag 的小写形式」，该假设不成立。
- **为什么是安全问题**：这是典型的「比较发生在归一化之后、但安全性依赖原值」缺陷。凡是用 `equalsIgnoreCase`、`toUpperCase()`、正则 `i` 标志、`strings.EqualFold` 做安全判断，又允许非 ASCII 输入的场合，都可能出现「检测看到一个值、后续逻辑使用另一个值」的歧义。
- **同类字符**：土耳其无点 `ı`→`I`、长 s `ſ`→`S`、开尔文符号 `K`(U+212A) 的 lower 为 `k`、`ß`→`SS`（部分实现）；与连字不同，这些多为 1→1 折叠，绕法取决于具体比较式。

## 触发条件

- 校验逻辑把输入与固定字符串做「原文不等 + 大写/折叠后相等」的组合比较，或只做单侧大小写比较。
- 输入未限定 ASCII 字符集、未做 NFKC/NFKC_Casefold 规范化、未做长度校验。
- 比较结果直接决定是否返回敏感结果（flag、权限、口令校验）。

## 利用步骤

1. 读代码确认比较式：如 `if s != "flag" and s.upper() == "FLAG": give_flag()`。
2. 选择大写会展开为目标字符的连字：目标含 `FL` 时用 `ﬂ`（U+FB02）。
3. 提交 `ﬂag`（U+FB02 + `ag`）；原文不等于 `flag`，`upper()` 得到 `FLAG`，两条件同时满足。
4. 若表单只接受 ASCII，可尝试 `ﬂ` 转义或 UTF-8 百分号编码（`%EF%AC%82`）。

## PoC

```python
s = 'ﬂag'          # ﬂag（U+FB02 + "ag"）
s != 'flag'             # True
s.upper() == 'FLAG'     # True
```

```http
POST /tool HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

input=%EF%AC%82ag
```

## 变体与关联

- **其它展开连字**：`ﬀ`(U+FB00)→FF、`ﬁ`(U+FB01)→FI、`ﬃ`(U+FB03)→FFI、`ﬄ`(U+FB04)→FFL、`ﬅ`(U+FB05)→ST；根据目标字符串需要的字母组合选择。
- **同类折叠异常**：`ſ`(U+017F)→S、`ı`→I、`K`(U+212A)→k、`ß`→SS；与「upper/lower 条件冲突」的登录绕过同源。
- **关联**：[[web-generic-auth-unicode-casefold-login-upper-lower-conflict]]（ſ 让 upper==大写 且 lower!=小写 同时成立，同一「大小写折叠非单射」原理的 1→1 变体）、[[web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass]]（先过滤后 toUpperCase）、[[web-java-framework-spring-antpathmatcher-unicode-long-s-case-bypass]]（ſ 大小写不敏感路由差异）。
- **边界**：比较前做 NFKC 会把连字归一为 `fl` 两个普通字母（此时 `ﬂag` 规范化后即等于 `flag`，反而被拦）；比较前做 ASCII 白名单/长度校验可防御。

## 检测与防御

- 检测：输入中出现 U+FB00–FB06 连字、U+017F、U+212A 等大小写映射异常字符；同一接口先提交 ASCII 失败、再提交 Unicode 近似串成功。
- 防御：安全相关的字符串比较先 `NFKC` 规范化并限制字符集/长度，再做原值精确比较；不要用大小写折叠结果做权限判定；口令/标识符禁止非 ASCII 或白名单化。
