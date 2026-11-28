---
id: binary-pwn-heap-calloc-is-mmapped-skip-memset-unsortedbin-leak
title: calloc 遇 IS_MMAPPED 跳过清零：空闲 unsorted chunk 残留 main_arena 指针经 printf 泄露 libc
type: scenario
domain: binary
path: binary/pwn/heap
technique: calloc-is-mmapped-skip-memset-unsortedbin-leak
aliases:
- calloc 不清零
- IS_MMAPPED 标志位
- chunk_is_mmapped
- unsorted bin 残留指针泄露
- 无 show 泄露 libc
- calloc mmapped leak
tags:
- pwn
- heap
- glibc223
- calloc
- is-mmapped
- unsorted-bin
- libc-leak
- uaf
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V745
  verified_at: '2026-11-14T09:25:10+08:00'
  notes: 已对照原文核对：calloc 的 chunk_is_mmapped 跳 memset 源码分支、0x71->0x73 两次自增、fd/bk=main_arena+88 与图 05-10 一致；PoC 未在本机执行。已修正 tcache 说明：glibc 2.26+ calloc 同样经 _int_malloc 消耗 tcache。
---

## 一句话结论

glibc 的 `calloc` 只在 `chunk_is_mmapped(p)` 为假时才执行 `memset`；若攻击者能通过 UAF 或越界写把某个空闲 unsorted bin chunk 的 size 低字节改成带 `IS_MMAPPED(0x2)` 标志的值，再让程序用 `calloc` 分配该块，返回的内存不会被清零，残留的 `fd`/`bk`（main_arena 指针）即可经 `printf("%s")` 等回显接口泄露 libc 基址，在没有 show 功能的堆题里也能打掉 ASLR。

## 原理

- x86-64 malloc chunk 头部的 size 字段低 3 位是标志：`PREV_INUSE=0x1`、`IS_MMAPPED=0x2`、`NON_MAIN_ARENA=0x4`；真实块大小为 `size & ~0x7`。
- glibc 2.23 的 `__libc_calloc` 在拿到 chunk 后有一段优化：`if (chunk_is_mmapped(p)) { if (perturb_byte) return memset(mem, 0, sz); return mem; }`。也就是说，标记为 mmap 分配的 chunk 被认为已由内核清零，不再 `memset`。
- `chunk_is_mmapped(p)` 的实现只是 `(p->size & IS_MMAPPED)`，并不验证块是否真的来自 `mmap`。攻击者只要把普通堆 chunk 的 size 低位第 2 个 bit 置 1，就能让 `calloc` 跳过清零。
- unsorted bin 中的空闲 chunk 前 16 字节（用户数据区起始处）是 `fd`/`bk`，指向 `main_arena` 内的固定偏移（glibc 2.23 原文为 `main_arena+88`）。正常 `calloc` 会把这两个指针清掉；标记 IS_MMAPPED 后它们原样保留。
- 原文的置位方法：先 free 一个大块进入 unsorted bin，再用 `calloc` 申请一个小块把该 unsorted 块切分，剩余空闲块（示例 size 低字节 0x71）紧跟在已分配小块之后；旧索引仍持有同一地址的 stale 指针，且全局 size 数组保存的是旧的较大值（0x7c），因此 `edit` 的越界检查被放行，对剩余块 size 低字节执行两次 `++`：0x71 → 0x73，即置上 `IS_MMAPPED` 并保留 `PREV_INUSE`。
- 之后 `calloc(0x60)` 从 unsorted bin 取出该块；分配器按掩码后的大小正常切分/返回，但清零分支因 `chunk_is_mmapped` 为真而跳过。若填充函数只写入很少数据（例如读到换行/EOF 就返回），缓冲区开头仍是 `fd`/`bk`，随后的 `printf("My new testament: %s")` 会按字符串输出这些字节直到 NUL，泄漏 libc 指针。
- 为什么成立：清零决策只信任一个可被堆溢出/UAF 篡改的标志位，而分配路径对该标志只做掩码处理；两处逻辑的不一致造成「已清零」假设被打破。

## 触发条件

- 目标 `calloc` 实现包含 `chunk_is_mmapped` 跳过 `memset` 的分支（glibc 2.23 原文环境如此；其它版本需按源码确认）。
- 能修改一个空闲 chunk（尤其 unsorted bin 内）的 size 标志位：UAF 编辑、逐字节自增、越界 1 字节写均可。
- 该块随后由 `calloc` 分配，且程序对分配出的缓冲区有打印/回显（如 `printf("%s", buf)`），或填充长度不足 16 字节、不会覆盖 `fd`/`bk`。
- 程序 add 使用 `calloc` 而不是 `malloc`+显式 `memset`；目标 chunk 能从 unsorted bin 被取到（glibc 2.26+ 的 `calloc` 同样经 `_int_malloc` 先消耗 tcache，需先排空或控制对应 tcache bin）。
- 需要已知目标 libc 中 main_arena 相关偏移以换算基址。

## 利用步骤

1. 布局：分配一个大于 fastbin 上限的块（原文请求 0x7c，chunk 0x90）和一个小块防止合并；free 大块使其进入 unsorted bin，`fd`/`bk` 指向 `main_arena+88`。
2. 用 `calloc` 申请一个小块（0x18），触发 unsorted bin 切分：原大块前部被重新分配，剩余空闲块位于其后，size 低字节示例为 `0x71`（0x70 | PREV_INUSE）。
3. 利用 UAF 与全局旧 size：旧索引指针仍指向切分后的块，`size_testaments[old]` 仍是旧的大值，`edit(offset=0x18)` 的越界检查通过；该偏移正好落在剩余空闲块的 size 低字节。
4. 对同一偏移自增两次（程序每次 edit 只做 `++ptr[offset]`，且允许编辑两次）：`0x71 -> 0x73`，即设置 `IS_MMAPPED`。
5. `calloc(0x60)` 分配该剩余块；`chunk_is_mmapped` 为真，跳过清零；若填充只消费少量输入，`fd`/`bk` 保留。
6. 读取程序打印的缓冲区内容，得到 main_arena 指针；减去目标 libc 的对应偏移得到基址。

## PoC

```python
# 交互示意（pwninit 补齐 libc 后；索引/尺寸按题目菜单调整）
add(0, 0x7c)                 # 大块，稍后 free 进 unsorted bin
add(1, 0x18)                 # 隔离块，防止与 top 合并
free(0)                      # unsorted bin: fd = bk = main_arena+88
add(2, 0x18)                 # calloc 切分；剩余空闲块 size 低字节 0x71
edit(0, 0x18)                # 旧索引 + 旧 size 0x7c 放行越界自增
edit(0, 0x18)                # 0x71 -> 0x73, IS_MMAPPED 置位
add(3, 0x60)                 # calloc 取该块，chunk_is_mmapped 为真 -> 不清零
leak = u64(io.recvuntil(b"\n", drop=True)[:6].ljust(8, b"\x00"))
libc_base = leak - MAIN_ARENA_OFFSET   # 按目标 libc 求差
```

```text
# 原文 pwndbg 验证
Free chunk (unsortedbin) | PREV_INUSE | IS_MMAPPED
Size: 0x73
fd: 0x7ffff7dd1b78   bk: 0x7ffff7dd1b78
```

说明：PoC 为原文流程的结构化复现，未在本机执行；`MAIN_ARENA_OFFSET` 需按实际 libc 版本计算。

## 变体与关联

- 变体：无需 UAF 逐字节自增，任何能写空闲 chunk size 的堆溢出/越界写都可置 `IS_MMAPPED`；也可在 free 前伪造 size。
- 变体：作者在原文中进一步用 fastbin dup 打 `__malloc_hook` + one_gadget 拿到 shell，属于本卡后续阶段（见关联卡）。
- 关联：[[binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget]]（泄露后的 fastbin dup 打 hook 链）、[[binary-pwn-heap-calloc-tcache-overlap-realloc-hook-onegadget]]（另一种 calloc 堆题泄露思路：改相邻块 size 造重叠后 show 泄 libc）、[[binary-pwn-heap-no-uaf-heap-leak-tcache-fastbin-stale-fd]]（无 UAF 的残留指针泄露变体）。
- 边界：填充函数完整覆盖 16 字节、程序分配后立即清零、或 calloc 实现不再信任该标志时，泄露失败；把 IS_MMAPPED 块再次 `free` 会走 mmap 释放路径，通常导致崩溃，需避免。

## 检测与防御

- 检测（CTF/审计视角）：`edit` 同时使用「旧指针 + 旧 size」、允许对已释放对象继续编辑；`calloc` 分配后直接打印未初始化缓冲区；堆 chunk size 出现异常的 0x2 标志位。
- 防御：分配后显式 `memset` 或初始化结构体；edit 校验指针是否仍有效并在 free 时置空；校验 chunk size 标志合法性（如开启 glibc 的 `MALLOC_CHECK_`/ASan）；不向用户回显未初始化内存。
