---
id: ctf-web-utf7-alternate-encoding-compare-bypass
title: CTF UTF-7 多义编码绕过字面比较：非 ASCII 段 +AGY-lag 解码后等于 flag，原串却 != flag
type: scenario
domain: ctf
path: ctf/web
technique: utf7-alternate-encoding-compare-bypass
aliases:
- UTF-7 转换工具
- +AGY-lag
- UTF-7 多义编码
- 编码规范等价类
- utf7 decode flag
tags:
- ctf
- web
- utf-7
- encoding
- canonicalization
- compare-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:23+08:00'
  notes: 已对照原文与img29核对：输入+AGY-lag得flag{please_visit_www.utf8everywhere.org_31a96b1ba2}；本地Python复核 '+AGY-lag'.encode().decode('utf-7')=='flag' 且 'fl+AGE-g'→'flag'，编码器不会主动生成+AGY-；修正变体示例补全为fl+AGE-g。未复跑目标。
---

## 一句话结论

当校验逻辑是「输入字面上不等于 `flag`，但把输入按 UTF-7 解码成 UTF-8 后等于 `flag` 就给 flag」时，可利用 UTF-7 对同一字符存在多种合法表示的性质：把 `f` 写成直接编码段 `+AGY-`（Unicode 码点 0x66 按 UTF-7 的 base64 规则编码），拼成 `+AGY-lag`，原串不是 `flag`，解码后恰为 `flag`。

## 原理

- **UTF-7 的 '+' 段**：UTF-7 允许把任意 Unicode 字符（包括 ASCII）放进 `+ ... -` 的 base64 段里；解码器遇到 `+` 就按修改版 Base64 解出一段 UTF-16BE 码元再转成 Unicode。ASCII 字符在其原始写法之外，都有 `+xxxx-` 形式的合法替代表示。
- **构造 `+AGY-`**：`f` 的码点 0x66，写成 16 位二进制 `0000 0000 0110 0110`，按 6 位重新分组为 `000000 000110 011000`，查 Base64 表得 `AGY`，故 `f` 可写成 `+AGY-`。与后面的 `lag` 拼成 `+AGY-lag`，整体解码为 `flag`。
- **比较发生在解码之后**：程序先检查「输入 != "flag"」再 `utf7_decode(input) == "flag"`。两个字面量不同的字符串在解码后落到同一结果，构成了编码层的规范等价类（canonicalization/aliasing）差异。
- **为什么成立**：UTF-7 不是规范唯一的编码——同一 Unicode 字符串有多种字节/文本表示；只比较「编码后的原文」而不做统一编码/规范化，就会被等价表示绕过。Python 的 `utf-7` 解码器接受手工构造的 `+AGY-`（编码器本身不会主动生成它，但解码是宽松的）。

## 触发条件

- 应用/题目对用户输入做 UTF-7 解码，再与固定字符串比较（或反之：先比较原文再解码使用）。
- 比较与使用之间存在编码差异：检测看原文、业务用解码值，或检测假设输入是 UTF-8/ASCII。
- 解码器支持 UTF-7 的 base64 段（多数标准库实现均支持）。

## 利用步骤

1. 阅读工具逻辑，确认流程是「输入先做 UTF-7→UTF-8 解码，再与 flag 比较」且要求输入原文不是 `flag`。
2. 取目标字符串的首字符 `f`（0x66），按 UTF-7 规则算出 base64 段 `AGY`，写成 `+AGY-`。
3. 拼接为 `+AGY-lag` 提交；解码结果 `flag` 与目标相等，原文不匹配 `flag`，校验通过。
4. 也可把任意位置字符替换成 `+xxxx-` 形式构造更多变体（如把 `a` 换成 `+AGE-`，得到 `fl+AGE-g`）。

## PoC

```text
输入：+AGY-lag
UTF-7 解码：flag
```

构造过程：

```text
0x66 -> 0000 0000 0110 0110 -> 000000 000110 011000 -> AGY
'f' 的 UTF-7 替代写法：+AGY-
最终：+AGY-lag -> flag
```

Python 验证（解码器接受该手工写法）：

```python
'+AGY-lag'.encode().decode('utf-7')  # 'flag'
```

## 变体与关联

- **同类编码别名**：`%uXXXX`、超长 UTF-8（Overlong encoding）、UTF-16/UTF-32 BOM、Unicode 转义 `f`、HTML 实体、GBK/UTF-7 混合——凡「检测用原文、使用走解码」都可能出现等价类差异。
- **真实场景对照**：UTF-7 型 XSS（老 IE 按 UTF-7 解析页面）、WAF 与后端解码不一致。
- **关联**：[[web-php-file-inclusion-iconv-ignore-dirty-byte-waf-bypass]]（iconv UTF-7 脏字节绕过 WAF，机制不同：利用非法字节被 //IGNORE 丢弃）、[[web-python-waf-json-unicode-escape-bypass]]（JSON Unicode 转义在解析后还原）。
- **边界**：比较前对输入做 `NFKC`/统一转码后再比较，或直接禁用 UTF-7 解码即可防御；若解码失败被当作错误拒绝，需保证构造的段合法。

## 检测与防御

- 检测：请求参数中出现 `+...-` 形式的 UTF-7 base64 段、非 UTF-8 的编码痕迹；比较失败但解码后可读的异常输入。
- 防御：统一使用 UTF-8 并对输入做规范化（NFC/NFKC）后再比较；不要对不可信输入做 UTF-7 解码；比较应基于解码后的规范形式且只保留一种表示。
