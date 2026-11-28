---
id: binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write
title: Unsorted Bin Attack 基础：控制 bk 使一次 malloc 把任意地址写成 main_arena 指针，改写全局变量触发后门（HITCON magic heap）
type: scenario
domain: binary
path: binary/pwn/heap
technique: unsorted-bin-attack-arbitrary-write
aliases:
- Unsorted Bin Attack
- unsorted bin 任意地址写
- bk 指针改写
- magic heap
- HITCON Training lab14
- main_arena+88 写入
tags:
- binary
- pwn
- heap
- glibc
- unsorted-bin
- arbitrary-write
- heap-overflow
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V747
  verified_at: '2026-11-14T10:06:05+08:00'
  notes: 已对照原文与 img/01-14 逐图核对：unsorted bin 双向链表结构图、minimal 例（p[1]=bk 改成 &target_var-0x10，malloc(400) 后 target 被写 0x7ffff7dd1b78=main_arena+88，bin 显示 [corrupted]）、挂入/修改/重新取出三张流程图与正文一致；HITCON magic heap 的 IDA、magic>0x1305 后门、0x20/0x90/0x20 布局与 exp 均与原文一致。修正点：原文将 bk 误写为 fd（代码实为 p[1]/bk），卡按机制写 bk 正确；另修正 unsorted bin 位置记法（bin 数组下标 1，2.23 的 main_arena+0x58）、注明 main_arena 偏移随 glibc 版本变化（2.27+/2.31 常见 +0x60），并补充 2.26–2.28 tcache 需填满/超过上限才进 unsorted bin 的触发条件。dedup_review 成立：既有 binary-pwn-heap-unsorted-bin-global-max-fast-bss-fake-fastbin-free-hook 为同原语的应用变体（global_max_fast→假 fastbin→free_hook），本篇为库内缺失的基础原语卡（含 magic heap 端到端 RCE），两者保留。dup-scan 无涉及本篇 pair。原文未标 glibc 版本，未设 affected_versions；全库惯例无 sources/source_url。未验证点：未在本机复跑 exp。
---

## 一句话结论

free 后进入 unsorted bin 的 chunk 其 `bk` 指向链表前驱；glibc 2.29 之前 `_int_malloc` 从 unsorted bin 取出该 chunk 时执行 `bck->fd = unsorted_chunks(av)` 且不校验 `bck->fd == victim`，把 `bk` 改成 `目标地址 - 0x10` 后，一次会扫描 unsorted bin 的 malloc（如与 victim 同大小）就会把 `main_arena` 中的 unsorted bin 头地址（一个约 0x7f 开头的大数、不可控）写入目标——可把全局变量改大绕过检查（如 HITCON magic heap 的 magic > 0x1305），或作为后续链的第一步（如改 `_IO_list_all`）。

## 原理

- **unsorted bin 结构**：对应 bin 数组下标 1（`unsorted_chunks(av) = bin_at(av, 1)`，64 位下 fd/bk 即 bins[0]/bins[1]；glibc 2.23 中该 chunk 头位于 `main_arena+0x58`），唯一一条双向循环链表，不按大小分类；free 一个非 fastbin 且不与 top chunk 相邻的 chunk、或分割大 chunk 的剩余部分 ≥ MINSIZE 时进入 unsorted bin；malloc 在 fastbin/small bin 找不到合适块时从 unsorted bin 取，大小匹配就直接返回，否则按大小链入对应 bin。插入在头部、取出在尾部（FIFO）。
- **攻击点**：取出 victim 时 glibc 的近似代码是 `bck = victim->bk; unsorted_chunks(av)->bk = bck; bck->fd = unsorted_chunks(av);`。`bck` 完全来自 chunk 的 `bk` 字段（攻击者可控）；`bck->fd = ...` 是「以 bck 为 chunk、把写操作施加到 bck+0x10」的任意地址写原语。把 `bk` 设为 `target - 0x10`，则写入目标是 `target`，写入值是 `unsorted_chunks(av)` 即 main_arena 中的 unsorted bin 头（本文 2.23 环境为 `main_arena+88`；2.27+/2.31 的 malloc_state 增加字段后常见为 `main_arena+0x60`/96，具体偏移随 glibc 版本变化）。
- **写入值不可控**：写入的是 arena 地址而非攻击者数据，因此该原语不能直接写 0 或指定值；典型用途是把目标变量改成一个「很大的数」以通过比较（magic heap 的 `magic > 0x1305`）、把 `_IO_list_all` 改到 main_arena 附近（House of Orange 与 smallbin chain 配合）等。
- **版本边界**：glibc 2.29 起在 unsorted bin 取出路径加入 `bck->fd == victim` 等完整性检查，`bk` 被篡改会直接 `malloc_printerr`，unsorted bin attack 失效；在更老版本（2.23/2.27 等，ctf 常见）上成立。原文未标注版本，使用前需按 libc 版本确认。
- **magic heap 案例**：`magic` 全局变量初值 0，main 中当输入 4869 且 `magic > 0x1305` 时调用后门 `l33t()`（`system("cat ./flag")`）；题目有堆溢出可改 freed chunk。申请 0x20（溢出源 chunk0）、0x90（victim chunk1）、0x20（防止 victim 与 top 合并），free(1) 后 chunk1 进 unsorted bin，从 chunk0 溢出改 chunk1 的 bk 为 `&magic - 0x10`，再 malloc(0x90) 触发取出，`magic` 被写成 `main_arena+88`（0x7f... 远大于 0x1305），输入 4869 拿到 flag。

## 触发条件

- glibc 2.29 之前（无 `bck->fd == victim` 校验）或目标 libc 未启用该检查。
- 若目标为带 tcache 的 2.26–2.28：victim 需大于 tcache 上限（>0x410）或先填满对应 tcache 链，否则 free 会进 tcache 而到不了 unsorted bin（本文 HITCON 例为无 tcache 的 2.23 环境）。
- 存在 UAF/堆溢出/任意写能修改一个已进入 unsorted bin 的 chunk 的 `bk` 字段。
- 能触发一次与 victim 大小匹配（或能走到 unsorted bin 取出流程）的 malloc。
- 目标写入地址可写（全局变量如 magic、`_IO_list_all` 等），且能接受「main_arena 地址」这种大数/指针值。

## 利用步骤

1. 布置 chunk：申请溢出源 chunk0、victim chunk1（如 0x90）、保护 chunk2 防止 victim 与 top chunk 合并后不进 unsorted bin。
2. `free(chunk1)`，确认其 fd/bk 均指向 `main_arena+88`（可用 show/泄露确认）。
3. 经溢出改写 victim 的 bk 为 `target - 0x10`，保持 size 字段不变（如 0xa1）。
4. 触发 `malloc(同大小)`；取出 victim 时完成 `bck->fd = unsorted_chunks(av)`，target 被写成 main_arena 地址；`bin` 视图会显示 `[corrupted]`。
5. 利用被改大的全局变量/被篡改的指针进入后续流程（magic heap 输入 4869 调后门；House of Orange 继续伪造 FILE）。

## PoC

最小复现（glibc 2.23 环境）：

```c
unsigned long target_var = 0;
unsigned long *p = malloc(400);
malloc(500);                 // 防止与 top 合并
free(p);
p[1] = (unsigned long)(&target_var - 2);   // bk = &target - 0x10
malloc(400);                 // 取出 victim，target_var = main_arena+88
```

magic heap exp 核心：

```python
create(0x20, "aaaa")   # 0 溢出源
create(0x90, "bbbb")   # 1 victim
create(0x20, "cccc")   # 2 防 top 合并
free(1)
payload = b"a"*0x20 + p64(0) + p64(0xa1) + p64(0) + p64(magic - 0x10)
edit(0, len(payload), payload)
create(0x90, "dddd")   # 触发 unsorted bin attack
sendline(b"4869")      # magic > 0x1305 -> l33t() -> cat flag
```

## 变体与关联

- 同原语用于 FSOP：把 `bk` 改成 `_IO_list_all - 0x10` 后配合 smallbin chain 伪造 FILE 见 `binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system` 与 `binary-pwn-heap-house-of-orange-topchunk-fsop-io-list-all-system`。
- unsorted bin 的另一用途（libc/heap 泄露）见 `binary-pwn-heap-calloc-is-mmapped-skip-memset-unsortedbin-leak`、`binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook`。
- 2.29+ 上需要任意写的场景改用 largebin attack（`bk_nextsize` 写入堆地址）见 `binary-pwn-heap-*largebin*` 系列卡。
- 伪造 unsorted chunk 绕过 prev_inuse 合并检查见 `binary-pwn-heap-fake-unsorted-chunk-prev-inuse-merge-bypass`。

## 检测与防御

- 使用 glibc 2.29+（unsorted bin 取出路径校验 `bck->fd == victim`）；对 chunk 链表 fd/bk 做完整性检查、堆元数据加密/隔离（safe-linking 针对 tcache/fastbin）。
- 检测：`bin`/堆 dump 出现 unsorted bin `[corrupted]`、`bk` 指向堆外、目标全局变量在 malloc 后被写成 `0x7f...` 的 libc 地址、以及随后条件跳转被绕过（如 magic 变量异常变大）。
