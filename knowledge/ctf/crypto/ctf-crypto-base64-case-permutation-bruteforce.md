---
id: ctf-crypto-base64-case-permutation-bruteforce
title: Base64 串大小写被篡改时枚举全部大小写组合还原明文：2^n 次解码并过滤非打印结果
type: scenario
domain: ctf
path: ctf/crypto
technique: base64-case-permutation-enumeration-decode
aliases:
- base64 大小写爆破
- AGV5IULSB3ZLVSE=
- base64 还原 hey!IloveU!
- 编码串大小写枚举
- 2^n 解码
tags:
- base64
- encoding
- bruteforce
- case-permutation
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V764
  verified_at: '2026-11-14T15:50:14+08:00'
  notes: 已对照原文与32张截图核对：AGV5IULSB3ZLVSE= 直接解码为 ey!B 一类乱码、大小写枚举后得到 hey!IloveU!，与原文脚本（DFS 枚举字母大小写、repr 含 \x 过滤）一致；本地复跑等价 PoC（13 个字母、8192 组合）确认 hey!IloveU! 在候选内。修正：原文卡内『改动一个字母大小写改变 1-2 个比特』表述不准，已改为『A-Z=0–25、a-z=26–51，同一字母切换大小写使 6-bit 值相差 26（0x1A）』。原文未标注版本，severity low 合理。dedup 候选 base64 padding 位隐写等为不同技术（related/new）。
---

## 一句话结论

题目给的 base64 字符串若被人为改乱大小写，直接解码会得到夹杂乱码的字节流；把串中每个字母的大小写逐位枚举（2^n 种组合），批量 base64 解码并丢弃含非打印字节的结果，就能还原出可读明文（原案例 `AGV5IULSB3ZLVSE=` → `hey!IloveU!`）。

## 原理

- Base64 是大小写敏感的 6-bit 编码：字母 `A-Z` 映射到 0–25、`a-z` 映射到 26–51，同一个字母切换大小写会让该 6-bit 值相差 26（0x1A），对应分组的解码字节随之错乱，整串解码结果大部分不可读。
- 原案例 `AGV5IULSB3ZLVSE=` 直接解码得到 `ey!B҇vKU!` 一类乱码：长度与 padding 都合法，但内容不对，提示「编码本身被改动过」。
- 若只有大小写被翻转，则明文仍在 2^n 个候选里（n 为串中字母数量）。n 小时（≤20 左右）完全可暴力；每个候选解码后按可打印字符过滤即可快速收敛。
- 过滤策略：丢弃含 `\x00-\x1f`/`\x7f+` 等非打印字节的结果（脚本用 `repr` 中是否出现 `\x` 判断），保留剩下可读字符串人工挑选。
- 这是 CTF 解码题的通用兜底：先确认字符集/长度/padding 合法，再怀疑「大小写/个别字符被手改」，用组合枚举恢复。

## 触发条件

- 给定字符串满足 base64 字符集与合法长度（4 的倍数，padding 正确）。
- 直接解码结果长度正确但内容大部分不可读，且字符串包含较多字母（大小写可疑）。
- 字母数量 n 使得 2^n 在可枚举范围内（一般 n ≤ 20，百万级）；n 过大时可先按已知明文片段/字典剪枝。

## 利用步骤

1. 校验候选串：仅含 `A-Za-z0-9+/=`，长度 4 的倍数，`=` 只在尾部。
2. 记录所有字母位置，枚举其大小写组合（DFS/笛卡尔积）。
3. 对每个组合做 base64 解码，过滤含非打印字节的结果。
4. 对剩余结果人工判断可读性，得到明文；若明文是口令/flag 直接使用。
5. 若是更大规模（n 大），可结合已知前缀、语言模型或分块枚举剪枝。

## PoC

```python
from base64 import b64decode
from itertools import product

s = "AGV5IULSB3ZLVSE="
pos = [i for i, c in enumerate(s) if c.isalpha()]

for case in product((str.lower, str.upper), repeat=len(pos)):
    cand = list(s)
    for i, f in zip(pos, case):
        cand[i] = f(cand[i])
    cand = "".join(cand)
    try:
        raw = b64decode(cand, validate=True)
    except Exception:
        continue
    if all(32 <= b < 127 for b in raw):   # 只保留可打印 ASCII 结果
        print(cand, raw)

# 输出中包含：AGV5IULSB3ZLVSE= 的一个大小写变体 -> b'hey!IloveU!'
```

## 变体与关联

- 变体：整串被换成自定义 base64 字母表（换表还原）见 [[ctf-crypto-base32-custom-alphabet-cyberchef-decode]]、[[ctf-crypto-custom-base64-charset-oracle-recovery]]。
- 变体：base32/base58 的大小写或字母表变体同理，先确认编码族再枚举。
- 关联：[[ctf-misc-base64-padding-bit-stego-recover]]（base64 padding 位隐写）；本卡处理的是「大小写被改动的可读性还原」。
- 边界：若改动包含字符替换/插入/删除，单纯大小写枚举不够，需要编辑距离搜索；n 过大时需剪枝。

## 检测与防御

- 检测：解码结果长度正确但不可打印、字符串像被手改过的 base64；数据管道中出现非规范大小写的 base64（同一字段两种大小写变体）。
- 防御：传输/存储 base64 时保持原样并校验解码结果可用性；对关键数据加签名/校验和，避免「编码串被改动仍被接受」；不要依赖 base64 提供任何完整性。
