---
id: ctf-misc-python-quine-self-output-reverse-sha256
title: CTF 自指程序 Quine：用 exec(s:=%r) 自包含构造，输出自身源码逆序或自身 SHA256
type: scenario
domain: ctf
path: ctf/misc
technique: python-quine-self-referential-output
aliases:
- 自复读的复读机
- Quine
- 输出自身程序
- exec(s:=%r)
- 自指程序
tags:
- ctf
- misc
- python
- quine
- self-reference
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V762
  verified_at: '2026-11-14T15:46:40+08:00'
  notes: 已对照原文与img26/27核对：逆序题img26提交经典%r变体、输出反序并回显flag{Yes!_Y0U_h4v3_a_r3v3r3d_Qu1ne_c9b72aed56}；哈希题img27输出137cfc0f71e852ba6e433ff88a70860315882076e46e19e0cb324427964129d8，本地对该格式化源码算sha256完全一致，flag{WOW_Y0Ur_c0de_0utputs_1ts_0wn_sha256_e6faa1ce5d}；本地验证基础exec(s:=%r)自输出成立。修正：原卡称格式化源码与内层s哈希恰好相同有误（实测不同），必须哈希完整源码。未复跑目标服务。
---

## 一句话结论

题目要求程序输出自己的源码（或其逆序、自身哈希）时，可用 Python 的 `exec(s:=%r)` 自指模板：源码字符串自身包含 `%r` 占位，模板对它做格式化后得到的正是完整源码，`exec` 再执行这段文本完成输出，从而构造出「输出等于自身」或「输出等于自身变换（逆序/SHA256）」的一行 Quine。

## 原理

- **Quine 的自指结构**：`exec(s:='print("exec(s:=%r)"%s)')` 中，字符串 `s` 的内容是 `print("exec(s:=%r)"%s)` 本身；`"exec(s:=%r)" % s` 用 `%r` 把 `s` 的 repr（带引号的源码文本）插回模板，结果恰好是完整的一行程序。`exec` 执行它时又打印出同样的文本，形成自复读。
- **海象运算符的作用**：`s:=...` 在 `exec` 的表达式求值中把字符串绑定到 `s`，使同一行内既能持有源码又能引用它；Python 3.8+ 可用。也可用经典的 `s='s=%r;print(s%%s)';print(s%s)`（`%%` 转义 `%`）实现。
- **输出逆序**：把 print 的参数整体加 `[::-1]`——`print(("exec(s:=%r)"%s)[::-1], end="")`，输出的就是源码的倒序字符串。注意加 `end=""`：`print` 默认在结尾补 `\n`，而校验通常比较「输出 == 源码（或其变换）」，多一个换行会失败。
- **输出自身 SHA256**：`print(__import__("hashlib").sha256(("exec(s:=%r)"%s).encode()).hexdigest(), end="")`；或在函数式变体中先 `import hashlib`。关键是把「模板格式化后的完整源码」拿去哈希，而不是把内层字符串 `s` 本身哈希——两者内容不同（实测前者 sha256 为 `137cfc0f71e852ba6e433ff88a70860315882076e46e19e0cb324427964129d8`，与截图中服务端回显一致），服务端比较的是提交代码整体的哈希。
- **运行环境**：服务端从标准输入读代码再 `exec()`，没有 `__file__`，因此不能 `open(__file__).read()`；可以 `os.system('ls')` 但进程低权限、读不到 flag——题目只要求输出自身，不要走执行命令的旁路。

## 触发条件

- 存在一个对提交代码做 `exec` 并校验输出的服务（CTF 题型），要求输出等于代码本身或其变换（逆序、哈希）。
- Python 3.8+（海象运算符）或可改用经典 `%r` 模板；服务端比较的字符串按字节精确匹配。

## 利用步骤

1. 确认校验方式：先提交随意代码观察回显，判断是「检查 reversed(code) == output」还是「sha256(code) == output」等。
2. 构造基础 Quine：`exec(s:='print("exec(s:=%r)"%s,end="")')`，先确认输出与代码一致（无多余换行）。
3. 逆序题：把 print 的内容用 `[...] [::-1]` 包起来：`exec(s:='print(("exec(s:=%r)"%s)[::-1],end="")')`。
4. 哈希题：把 print 的内容换成 `__import__("hashlib").sha256((...).encode()).hexdigest()`，末尾同样 `end=""`。
5. 提交后服务端分别校验 reversed(code)==output / sha256(code)==output，通过即返回 flag。

## PoC

```python
# 基础自指（输出自身）
exec(s:='print("exec(s:=%r)"%s,end="")')

# 经典 %r 模板变体（输出自身）
s='s=%r;print(s%%s)';print(s%s)

# 逆序输出自身源码
exec(s:='print(("exec(s:=%r)"%s)[::-1],end="")')

# 输出自身源码的 SHA256
exec(s:='print(__import__("hashlib").sha256(("exec(s:=%r)"%s).encode()).hexdigest(),end="")')

# 经典模板的 SHA256 变体
import hashlib;s='import hashlib;s=%r;print(hashlib.sha256((s%%s).encode()).hexdigest(),end="")';print(hashlib.sha256((s%s).encode()).hexdigest(),end="")
```

注意：`end=""` 不可省略；校验按字符串精确比较，换行差异会直接判失败。

## 变体与关联

- **其它自指技巧**：`lambda` 自应用（`(lambda s: s % s)`）、字符串内嵌自身、`_` 变量复用、通过异常 traceback 泄露源码。
- **多语言**：JS/Perl/Ruby 均有等价 Quine；SQL 场景有专门的 SQL Quine（见关联卡）。
- **关联**：[[web-generic-sqli-replace-hex-self-referential-quine]]、[[web-generic-sqli-make-set-quote-derived-table-quine]]（SQL 注入中让查询结果等于 payload 自身的 Quine 构造）、[[ctf-web-shell-arithmetic-expansion-no-alnum-string]]（受限字符集下的自包含命令构造）。
- **边界**：服务端若对代码做 AST 白名单、限制长度或禁止 `exec`/`__import__`，该构造不可用；校验若允许末尾空白，`end=""` 非必需但仍建议。

## 检测与防御

- 检测：提交的代码包含 `exec(s:=`、`%r` 自格式化、`[::-1]` 与 `sha256(` 组合等典型 Quine 特征；同一来源连续多次提交高度自指的代码。
- 防御：代码执行服务限制语言特性（禁 `exec`/动态导入）、限制代码长度与字符集，或改用固定接口而非任意代码；校验输出时统一 `strip()` 并限制可用内置函数。
