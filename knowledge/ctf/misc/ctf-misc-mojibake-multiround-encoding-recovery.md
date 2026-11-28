---
id: ctf-misc-mojibake-multiround-encoding-recovery
title: CTF 乱码恢复：VSCode 多轮 Save/Reopen with Encoding 逆向编码链，把双重误解码文本还原为中文 flag
type: scenario
domain: ctf
path: ctf/misc
technique: mojibake-multiround-encoding-recovery
aliases:
- 从零开始的火星文生活
- VSCode 编码转换
- Reopen with Encoding
- Save with Encoding
- 乱码还原
tags:
- ctf
- misc
- encoding
- mojibake
- vscode
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:38+08:00'
  notes: 已对照原文与img21-25核对VSCode链 Save GBK→Reopen UTF-8→Save ISO8859-1→Reopen GBK；按Reopen=decode/Save=encode语义重写脚本，并用构造样本端到端验证：中间层'ÎÒ¹¥…'与img23一致、最终还原中文，原脚本同编码decode/encode互相抵消有误已修正；img25可见flag{H4v3_FuN_w1Th_3nc0d1ng…。未拿到原附件、未复跑原题。
---

## 一句话结论

当附件文本显示为乱码（如中文被按错误编码解码后再被保存成另一种编码，形成双重误解码）时，用编辑器的「Save with Encoding / Reopen with Encoding」交替操作，按 `GBK → UTF-8 → ISO8859-1 → GBK` 的链一步步逆向每一次错误转换，即可恢复出原始中文内容并读到其中隐藏的 flag。

## 原理

- **Reopen 与 Save 是互逆的两个动作**：`Reopen with Encoding` 用指定编码**重新解释现有字节**（不改文件内容，只改「怎么理解」）；`Save with Encoding` 把当前文本按指定编码**重新编码后写回字节**（把「理解」固化为字节）。
- **乱码是编码链复合的结果**：原始 UTF-8 中文内容若先被当成某种单字节编码（如 ISO-8859-1）显示、再按另一种编码（如 GBK）保存，就会形成两层错位。单看最终字节无法直接判断中间经过哪些编码，但每做一次「Save 成上一层的编码 + Reopen 成上上层编码」，就相当于沿着错误链回退一步。
- **本题的链**：附件以 UTF-8 打开显示为第一层乱码；`Save with Encoding → GBK` 把当前乱码字符按 GBK 写回，`Reopen with Encoding → UTF-8` 用 UTF-8 重读，得到第二层乱码（此时可读性变好但仍不对）；再 `Save with Encoding → ISO8859-1`、`Reopen with Encoding → GBK`，得到正确中文。链中的每一步都是「把当前理解写回字节、再换一种理解」。
- **为什么成立**：文本文件本身不带编码元数据，字节到字符的映射由读取方决定；错误链的每一步都是可逆的映射组合，找到正确的回退顺序就能还原。若中间某步涉及有损编码（字符在该编码中不可表示），还原会失败——这是该方法的边界。
- **命令行等价**：Python 中同样可做 `bytes.decode(enc1).encode(enc2)` 之类的链式转换，遍历候选编码组合并检测结果是否为可读中文/ASCII，可批量还原。

## 触发条件

- 拿到一份文本/源码/数据文件，内容呈乱码但字符集特征可辨（如 `ÎÒ¹¥...` 是 GBK 字节被按 Latin-1 显示的典型形态）。
- 乱码由多次编码错误叠加而成，且各层编码均为可逆（无字符丢失）。
- 有支持按编码重读/重存的编辑器（VSCode 的 Reopen/Save with Encoding、Notepad++ 的编码菜单等）。

## 利用步骤

1. 以 UTF-8 打开附件，观察乱码形态，记录状态栏当前编码。
2. 按题目/经验选择回退链，本题为：`Save with Encoding → GBK` → `Reopen with Encoding → UTF-8` → `Save with Encoding → ISO8859-1` → `Reopen with Encoding → GBK`。
3. 每一步之后观察文本：中间态可能仍是乱码，但字符形态会逐步接近正确内容。
4. 最后一步 `Reopen with Encoding → GBK` 后应显示正常中文，读取文中 flag。
5. 若链不对，尝试其它常见单字节编码（Big5、Shift-JIS、Windows-1252 等）与 UTF-8/UTF-16 的组合，或改用脚本穷举。

## PoC

```text
# VSCode 操作序列（初始以 UTF-8 打开）
Save with Encoding      -> GBK
Reopen with Encoding    -> UTF-8
Save with Encoding      -> ISO8859-1
Reopen with Encoding    -> GBK
# 结果：正常中文文本，含 flag{H4v3_FuN_w1Th_3nc0d1ng...}
```

脚本化等价思路（严格对应编辑器的 Reopen=decode、Save=encode 语义，方向不需要遍历）：

```python
data = open('attachment.txt', 'rb').read()
# 初始 Reopen with Encoding -> UTF-8（第 1 层乱码）
s = data.decode('utf-8')
# Save with Encoding -> GBK，再 Reopen with Encoding -> UTF-8（第 2 层乱码）
s = s.encode('gbk').decode('utf-8')
# Save with Encoding -> ISO 8859-1，再 Reopen with Encoding -> GBK（正确中文）
s = s.encode('iso-8859-1').decode('gbk')
print(s)
```

说明：`Save with Encoding` 把当前文本按指定编码写回字节（encode），`Reopen with Encoding` 用指定编码重新解释字节（decode）；链的顺序与方向由乱码形态决定，编辑器里是同一操作的交互化。

## 变体与关联

- **单层乱码**：只需「Save 成错误解码的编码 + Reopen 成原编码」两步，如 UTF-8 被当 GBK 显示后 `Save as GBK → Reopen as UTF-8`。
- **多义编码**：UTF-7、CESU-8、GB18030 四字节区等也可制造类似多层错位。
- **关联**：[[ctf-misc-broken-docx-zip-mtime-thumbnail-stego]]（从文件结构线索恢复内容）、[[ctf-misc-unicode-variation-selector-hex-stego]]（Unicode 维度的隐藏信息）。

## 检测与防御

- 检测：文本中出现典型的跨编码乱码序列（`ÎÒ`、`æˆ‘`、`锟斤拷` 等），且内容含 flag/密钥等敏感串；同一文件多次转码后字符集特征不一致。
- 防御：数据落盘/传输时统一使用 UTF-8 并显式声明编码；避免用单字节编码中转二进制文本；重要数据附带校验和以发现编码损坏。
