---
id: binary-pwn-heap-tcache-poisoning-oob-overlap-books-environ-rop-orw
title: tcache 投毒完整链（GreyCTF writemeabook）：OOB 扩 chunk size 造 overlap → 毒化已 free 块的 next 分配到 books 结构 → 改 GOT 泄 libc → environ 泄栈 → ROP ORW 过 seccomp
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-poisoning-oob-overlap-global-struct-environ-rop-orw
aliases:
- tcache 缓存投毒
- tcache poisoning
- writemeabook
- GreyCTF 2023 pwn
- tcache next 指针改写
- books 结构任意写
- seccomp ORW ROP
tags:
- pwn
- heap
- tcache
- tcache-poisoning
- chunk-overlap
- off-by-oob
- got-hijack
- environ
- rop
- seccomp
- orw
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-14'
verification:
  verified_by: verifier-V712
  verified_at: '2026-11-14T00:21:01+08:00'
  notes: 已对照原文与 11 张截图逐张核对（how2heap glibc_2.27 源码、chunk 示意图、books 结构、free@got→stdout 泄露、栈帧、books 伪造条目）；修正：OOB 后 chunk2 size 调试截图为 0x21→0x41（0x31 是 chunk1 自身 size，且 0x41 为 write_book 的 magic），并修正 PoC 的 add 尺寸使其与 0x30/0x20/0x40/0x40 布局自洽；堆布局随运行变化，PoC 为示意；原文 exp 在外部仓库、未在本机复跑；原文未标注受影响版本，未设 affected_versions
---

# 一句话结论

glibc tcache 的空闲链表 `next` 指针就存放在空闲 chunk 的用户数据前 8 字节（`chunk2mem = chunk + 0x10`），因此只要有一次 0x10 字节的 OOB/overlap 能改写已释放 chunk 的 `next`，后续同尺寸 `malloc` 就会返回任意目标地址。GreyCTF 2023 `writemeabook` 的完整链是：`rewrite_book` 按包含 0x10 头部的 `books[idx].size` 读入造成 0x10 OOB → 改大相邻 chunk 的 size 与下一块 overlap → free 后改写其 `next` 指向全局 `books` 数组 → 把 book 条目的 size/指针伪造成 `stdout@got`、`free@got`、`books` 自身等 → 劫持 `free@got` 为 `puts` 打印 libc 地址、再用 `environ` 泄栈、向栈返回地址写 ROP，用 `open/read/write` 读 flag，绕过只允许 read/write/open/exit 的 seccomp。

# 原理

- **tcache 结构（glibc 2.26+）**：每个线程有 `tcache_perthread_struct { char counts[64]; tcache_entry *entries[64]; }`，`tcache_entry` 只有一个 `next` 指针；默认每 bin 最多 7 个 chunk，大小 ≤ 0x408（含 chunk 头）的 chunk 优先进 tcache；`tcache_put` 头插、`tcache_get` 弹头并把 `entries[idx]` 更新为 `e->next`，是 LIFO 链表。
- **投毒的根本原因**：`tcache_put` 里 `tcache_entry *e = (tcache_entry *) chunk2mem(chunk)`，即 `next` 直接落在空闲 chunk 的用户数据起始处。free 之后该内存仍可被 UAF/overlap 写入，改写 `next` 就等于伪造链表下一项；`tcache_get` 不校验目标是否为真实 chunk（新版本只加 16 字节对齐检查），于是可以 `malloc` 出任意地址。与 fastbin 相比无需 size 校验/伪造 chunk 头，是 tcache 时代最简单的任意分配原语。
- **漏洞点**：`write_book` 申请 `size = read_len + 0x10` 并把含 0x10 尾部的 `size` 存进 `books[idx].size`；`rewrite_book` 用 `books[idx].size` 作为 `read` 长度，比实际用户数据多 0x10 字节，正好溢出到下一个 chunk 的 size 字段。改写尾部写入的 magic 值 0x41 正好落到下一 chunk 的 size 字段：调试截图中 chunk2 的 size 从 0x21 变为 0x41（0x20→0x40 chunk），chunk2 与 chunk3 形成 overlap，可改写 chunk3 释放后的 `next`。
- **布局与顺序**：申请 4 个 chunk（chunk1 用于 OOB、chunk2 用于改写 next、chunk3 用于被毒化、chunk4 用于填充 0x40 tcache），先 `edit(1,"K"*0x20)` 改 chunk2 size，再 free chunk4 占住 0x40 tcache 槽位，free chunk3 后通过 chunk2 的 overlap 写把 chunk3 的 `next` 改成 `books` 全局数组地址（非 PIE 固定 `0x4040e0`）；两次 `malloc(0x40)`：第一次返回 chunk3，第二次返回 `books`。
- **任意写升级**：`books` 每项是 `{size(8B), chunk_ptr(8B)}`，把返回的 books 内存写成四组伪造条目：`{0xff, stdout@got}`、`{0x8, free@got}`、`{0x8, secret_msg}`、`{0xff, books}`（最后一项让 books 指向自身，可反复改写）。之后 `rewrite_book(2, p64(puts))` 把 `free@got` 改为 puts，`throw_book(1)` 触发 `free(stdout@got)` → 实际调用 `puts(stdout@got)` 打印 stdout 的 libc 地址，算出 libc base。
- **泄栈与 ROP**：把某个 book 条目指向 `environ`，`rewrite_book` 读出栈上环境变量指针；再把另一条目指向该栈帧附近的返回地址，写入 ROP 链。程序有 seccomp 只允许 `read/write/open/exit`，因此 ROP 用 `open("/flag", O_RDONLY)` → `read(3, buf, 0x100)` → `write(1, buf, 0x100)` → `exit`，字符串 `/flag` 直接附在栈上 ROP 链尾部。
- **辅助泄露**：菜单隐藏选项 `1337` 在首次输入 fav_num 时对指定 slot 打印一次 chunk 地址，用于获得堆地址（book 结构/堆布局需要）。
- **版本边界**：本链依赖 tcache `next` 为明文指针（glibc 2.27 环境，原文参考 how2heap glibc_2.27）。glibc 2.29+ 加入 `key` 使同块 double free 被检测（但 UAF 改 next 仍可行），2.32+ 加入 safe-linking（`next = ptr ^ (pos>>12)`）且取出时检查 16 字节对齐，直接写明文目标地址会失败，需要先泄露堆页号再编码；2.34+ 移除 `__free_hook`/`__malloc_hook`，最终落点需改为栈/IO/exit_funcs。

# 触发条件

- 目标为带 tcache 的 glibc（2.26+，本链原文 2.27 语境），程序存在"能写已释放 chunk 用户区"的 UAF 或 overlap 原语。
- 程序非 PIE、存在固定的全局数组（如 `books`）可作毒化目标；或已有堆/libc 地址泄露可计算目标。
- 有可反复调用的编辑/删除原语把任意分配升级为任意读写；最终有可控的 ROP 落点（栈返回地址）与泄 libc/栈的途径。
- CTF/授权环境；程序只开了 seccomp（本例白名单 read/write/open/exit），无其他阻断。

# 利用步骤

1. 情报收集：确认 glibc 版本与 tcache 行为、是否 PIE、是否有沙箱；用隐藏菜单泄一次堆地址。
2. 布置 4 个 chunk：chunk1（用于 OOB）、chunk2（改 size 并 overlap）、chunk3（被毒化）、chunk4（占 tcache 槽）。
3. `edit(1, b"K"*0x20)` 溢出 0x10 字节，把 chunk2 的 size 从 0x21 改成 0x41（调试截图值，0x41 即 magic），使 chunk2 覆盖 chunk3。
4. free chunk4 填充 0x40 tcache（保证后续 free chunk3 进 tcache 且计数正确），再 free chunk3。
5. 通过 chunk2 的 overlap 写覆盖 chunk3 用户区前 8 字节（`next`）为 `books` 地址（如 `0x4040e0`）。
6. 连续两次 `malloc(0x40)`：第一次拿 chunk3，第二次返回 `books`；把伪造的 book 条目 `{size, target}` 写入，得到"对任意地址按 size 读写"的能力（book 4 指向 books 自身以便反复布置）。
7. 改 `free@got` 为 `puts`，释放 `stdout@got` 对应的伪 book，打印 libc 地址并计算 base。
8. 用 `environ` 泄栈地址，定位当前栈帧返回地址，写入 ORW ROP 链（open/read/write/exit + "/flag"）。
9. 退出菜单触发 ROP 读取 flag；必要时按堆布局偏移调整（原文记录了一次完整调试布局）。

# PoC

关键片段（pwntools，省略菜单交互函数）：

```python
# 1) 4 chunks（chunk size）: 0x30 / 0x20 / 0x40 / 0x40
add(1, b'A'*0x10); add(2, b'B'); add(3, b'C'*0x20); add(4, b'D'*0x20)

# 2) OOB：chunk1 写满后尾部签名/magic 覆盖 chunk2 size 0x21 -> 0x41
edit(1, b"K"*0x20)

# 3) 占位 + free chunk3，overlap 改 next -> books
throw(4)
throw(3)
edit(2, p64(0x4040e0))            # chunk3->next = books

# 4) 两次 malloc：取 chunk3，再取 books
add(5, b'E'*0x20); add(6, b'F'*0x20)

# 5) 伪造 books 条目 {size, ptr}
edit(6, pwn.flat([
    0xff, exe.sym.stdout,          # book1 -> stdout@got
    0x8,  exe.got.free,            # book2 -> free@got
    0x8,  exe.sym.secret_msg,      # book3
    0xff, exe.sym.books,           # book4 -> books 自身
] + [0]*0x60, filler=b"\x00"))

# 6) free@got = puts；free(book1) 打印 stdout 地址
edit(2, pwn.p64(exe.sym.puts))
throw(1)
# 7) environ 泄栈、栈上写 ROP（open/read/write/exit + "/flag"）
```

原文 exp 与题目源码：`github.com/ret2school/ctf` 的 `2023/greyctf/pwn/writemeabook`（未在本机复跑）。

# 变体与关联

- tcache 基础/版本差异：[[binary-pwn-heap-glibc232-safe-linking-page-leak-freehook-onegadget]]（2.32+ safe-linking 编码）、[[binary-pwn-heap-glibc243-tcache-key-bypass-got-system]]（key 绕过 double free + GOT 投毒）、[[binary-pwn-heap-glibc238-offby-null-largebin-tcache-perthread-stdout-stack-rop]]（tcache_perthread_struct 改写）。
- 同类"改 size 造 overlap"：[[binary-pwn-heap-size-field-overlap-freehook-after-free-reuse]]、[[binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook]]。
- 任意地址分配到全局结构/栈：[[binary-pwn-heap-uaf-tcache-poison-global-environ-stack-rop]]、[[binary-pwn-heap-glibc235-uaf-tcache-ptr-array-rbp-rop]]。
- 变体方向：目标不一定是全局 `books`，也可以是 `tcache_perthread_struct`（扩容 counts）、`__free_hook`（2.31 前）、`_IO_list_all`/FSOP、栈返回地址；seccomp 场景把 ROP 换成 ORW 即可。

# 检测与防御

- 对 CTF/程序加固：升级 glibc 启用 tcache key 与 safe-linking；开启 PIE 消除固定全局目标；编译期加入 `-D_FORTIFY_SOURCE`、ASan 检测 OOB；seccomp 只能限制执行原语，不能阻止任意读写。
- 对现实程序：任何"按存储的原始大小读入、而实际数据区少一个头部"的逻辑都会产生 OOB，应在写回/读入时严格区分用户数据长度与 chunk 大小；对 UAF 及时置空指针。
- 运行侧检测：监控分配返回地址落在模块全局区/栈等非堆区域（tcache 投毒的典型特征）、`free@got` 等 GOT 被改写、以及对 `environ` 的异常读取；glibc 新版本的 `tcache_get` 对齐检查与 `malloc_printerr` 日志可作为线索。
