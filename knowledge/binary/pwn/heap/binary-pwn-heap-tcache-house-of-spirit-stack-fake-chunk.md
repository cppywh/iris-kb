---
id: binary-pwn-heap-tcache-house-of-spirit-stack-fake-chunk
title: Tcache House of Spirit：在可控内存伪造 size=0x40 的 fake chunk 直接 free，tcache_put 宽松检查后 malloc 取回栈上假块
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-house-of-spirit-stack-fake-chunk
aliases:
- tcache house of spirit
- tcache 版 house of spirit
- 伪造 chunk 直接 free
- tcache fake chunk free
- stack fake_chunks
- tcache_put 无校验
tags:
- pwn
- heap
- tcache
- house-of-spirit
- fake-chunk
- stack
- glibc
cve: []
affected_versions: glibc >= 2.26（tcache 引入；原文未标注具体测试版本）
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V716
  verified_at: '2026-11-14T01:58:35+08:00'
  notes: 已对照原文 house of spirit 节与图 13 核对：fake_chunks[1]=0x40、free(&fake_chunks[2]) 后 0x40 tcache bin 指向栈 0x7ffffffde10、malloc(0x30) 断言同址一致；未本机复跑。
---

## 一句话结论

tcache 的 `tcache_put()` 只按传入指针处 chunk 的 `size` 计算 bin 索引并把块挂链，不像 fastbin 那样校验下一个 chunk 的 size 是否合理；因此只要在可控内存（如栈上数组）里伪造一个 `size=0x40` 的 fake chunk，把指向其用户区的指针交给 `free()`，它就会被当作 0x40 的 tcache 块缓存，之后 `malloc(0x30)` 直接把这块栈内存返回给程序——这就是 tcache 版 House of Spirit，一次可控的「任意地址释放 → 任意地址分配」原语。

## 原理

- **tcache_put 的检查面**：`_int_free()` 在 tcache 路径里读取 `chunk->size` 计算 `tc_idx`，再调用 `tcache_put()` 把 chunk 压入单链；整个过程不检查下一个 chunk 的 `size`（fastbin 的 House of Spirit 需要伪造下一个 chunk 的 size 通过 `chunksize_nomask` 检查，tcache 版没有这一步），也不与 top chunk 合并。
- **fake chunk 的布局**：在栈上声明 `unsigned long long fake_chunks[10]`，把 `fake_chunks[1]` 写成 0x40（这是假块的 size 字段，`&fake_chunks[0]` 是假块头部地址），令 `a = &fake_chunks[2]`（假块用户区起始，即 `malloc` 返回地址）。`free(a)` 时 glibc 把 `a-0x10` 当作 chunk 头，读到 size=0x40，于是把该假块挂进 0x40 的 tcache bin。
- **取回**：`malloc(0x30)` 请求对应 0x40 的 chunk，tcache 命中，直接返回 `&fake_chunks[2]`。程序随后对这块「堆块」的写入落在栈上，可覆盖栈变量/返回地址/函数指针，具体危害取决于栈布局。
- **为什么前面要先 `malloc(1)`**：文中先分配一个小块，是为了避免 fake chunk 释放后与 top chunk 相邻触发合并/尺寸检查；在 tcache 路径中这一步不是必须，但在混合 bin 场景下可让行为更稳定。
- **与 fastbin House of Spirit 的差别**：fastbin 版需要伪造 next chunk 的 size 与 `PREV_INUSE` 等字段，还要通过 `fastbin_index`/`chunksize` 检查；tcache 版只关心 fake chunk 的 size 是否对齐且落在 0x20–0x410，因此构造更简单，但需要目标代码路径确实调用 `free(可控指针)`。
- **版本注意**：tcache 自 glibc 2.26 引入；2.32+ 的 safe-linking 只影响 fd 编码，本原语不需要伪造 fd，仍然成立。

## 触发条件

- glibc 2.26+（启用 tcache）。
- 程序存在 `free(用户可控指针)` 原语（例如链表 next/回调/全局缓冲区指针直接交给 free）。
- 可控内存（栈/堆/BSS）中能布置 fake chunk 的 size 字段（0x20–0x410、16 字节对齐）。
- 后续能发起与 fake chunk size 匹配的 `malloc` 请求，且程序会使用返回指针。

## 利用步骤

1. 在可控内存布置 fake chunk：`fake_chunks[1] = 0x40`，`a = &fake_chunks[2]`。
2. `free(a)`：`_int_free` 把 `a-0x10` 当 chunk 头，读到 size=0x40，挂入 tcache 0x40 链。
3. `malloc(0x30)`：tcache 命中，返回 `&fake_chunks[2]`，即程序获得指向栈上伪造区域的可写指针。
4. 通过该指针覆写栈上目标（返回地址、函数指针、长度变量等）；在真实题目里通常先把 fake chunk 放到 BSS/全局结构，再借返回指针改写 GOT 或 hook。
5. 若 free 后目标块与 top 相邻或落入其它 bin，按需先做一次小分配/或改用 fastbin 版 House of Spirit。
6. 目标环境验证时用 gdb 检查 tcache bin 链与返回地址。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

int main()
{
    setbuf(stdout, NULL);
    malloc(1);                       // 防止与 top chunk 相邻（demo 习惯）

    unsigned long long *a;
    unsigned long long fake_chunks[10];

    printf("fake_chunk addr is %p\n", &fake_chunks[0]);
    fake_chunks[1] = 0x40;           // fake chunk 的 size 字段
    a = &fake_chunks[2];             // fake chunk 的用户区
    free(a);                         // tcache_put：按 0x40 挂入 tcache

    void *b = malloc(0x30);          // 命中 tcache 0x40
    printf("malloc(0x30): %p\n", b);
    assert((long)b == (long)&fake_chunks[2]);
    return 0;
}
```

说明：代码与文中 demo 一致；调试截图显示 free 后 0x40 tcache bin 指向 `0x7ffffffde10`（栈上 fake chunk），`malloc(0x30)` 返回同一栈地址。未在本机复跑。

## 变体与关联

- [[binary-pwn-heap-house-of-spirit-bss-counter-fake-chunk-strlen-got]]：fastbin 版 House of Spirit（BSS 计数器拼 size=0x40），需要额外通过 fastbin 的下一个 chunk 检查；本卡是 tcache 版，构造更简单、bin 不同。
- [[binary-pwn-heap-tcache-stashing-unlink-calloc-stack-fake-chunk]]：同样在栈上布置 fake chunk，但走 smallbin→tcache stashing 的 `bck->fd` 写入路径；本卡是直接 `free(fake)` 的 tcache 路径。
- [[binary-pwn-heap-fastbin-fd-fake-chunk-bss-arbitrary-alloc]]：fastbin fd 指向 BSS 假块的任意分配；本卡是把假块本身 free 进 tcache 再取回。
- 变体：fake chunk 可放在 BSS/堆/栈；size 可换成 0x20–0x410 中任一合法值；若 `free` 前有 `size` 校验，可配合堆溢出先改真实块 size。
- 边界：需要可控的 `free` 指针；size 必须对齐且落在 tcache 范围；后续 `malloc` 请求要与 fake size 匹配；现代 glibc 的 tcache key/safe-linking 不影响本原语，但会影响后续 fd 伪造。

## 检测与防御

- 检测：`free()` 参数不在任何已分配 chunk 的用户区范围内（可用分配器审计/影子内存）；tcache bin 中出现非堆地址（栈/BSS 指针）。
- 检测（利用侧取证）：gdb/堆插件中 tcache bin 指向栈或 BSS；进程崩溃在 `free(): invalid pointer`/`free(): invalid size` 附近时检查是否有人为 fake chunk。
- 防御：不在业务代码里把不可信指针直接交给 `free`；使用 hardened allocator（Scudo/Hardened malloc）及 glibc 新版本缓解；对指针来源做白名单校验。
- 认知：本卡是原语级技术，最终危害取决于能否把「栈上可写指针」升级为返回地址/函数指针覆盖；单独 free 假块不构成 RCE。
