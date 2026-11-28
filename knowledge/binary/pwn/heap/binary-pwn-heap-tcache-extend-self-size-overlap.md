---
id: binary-pwn-heap-tcache-extend-self-size-overlap
title: Tcache Extend：free 前改当前 chunk 自身 size 后以更大请求取回，用户区越过下一个 chunk 头部形成重叠
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-extend-self-size-overlap
aliases:
- tcache extend
- tcache 扩展
- 改自身 size 扩展
- free 前改 chunk size
- tcache 相邻 chunk 重叠
- chunk extend tcache
tags:
- pwn
- heap
- tcache
- chunk-extend
- overlap
- uaf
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
  verified_at: '2026-11-14T01:58:33+08:00'
  notes: 已对照原文 tcache extend 节与图 09 核对：改自身 size 0x91→0xa1、free 后同地址 malloc(0x90) 取回一致；标题已由「已释放 chunk」修正为「free 前改当前 chunk」；未本机复跑。
---

## 一句话结论

tcache 下做 chunk extend 比 fastbin 简单：不需要正确伪造下一个 chunk 的 size/prev_inuse，只要在 free 前把**当前 chunk 自己的 size 字段**改大（例如 0x91→0xa1），free 后它按新 size 进入对应 tcache bin；随后用一个更大的 `malloc` 请求把它取回，用户区就会越过原边界覆盖下一个 chunk 的头部，形成可控的 chunk 重叠，为 tcache poisoning/任意地址分配或改下一块元数据铺路。

## 原理

- **tcache 的 free 只按当前 size 入 bin**：`_int_free()` 在 tcache 路径里用 chunk 头部的 `size` 计算 `tc_idx`，把块挂进 `tcache->entries[tc_idx]`；它不会像 unsorted/small bin 那样检查下一个 chunk 的 `size` 是否一致，也不清 `PREV_INUSE`、不做合并。因此攻击者只要能让 `free()` 读到一个被改大的 `size`，这块内存就会以「更大的尺寸」被缓存。
- **取回时按请求大小命中同一 bin**：例如原 chunk 由 `malloc(0x80)` 得到（size 0x91），把 `size` 改成 0xa1 后 free，它会进入 0xa0 的 tcache bin；再 `malloc(0x90)`（请求对应的 chunk size 为 0xa0）就会命中并返回同一块。此时程序拿到的用户区长度按 0xa0 块计算，实际可写范围覆盖原本紧邻的 `p2`（`malloc(0x20)`）的 `prev_size`/`size` 等头部字段。
- **与 fastbin chunk extend 的差别**：fastbin/unsorted 变体通常需要同时正确设置下一个 chunk 的 `size`、`prev_inuse` 或 `prev_size` 才能让 free/合并逻辑接受；tcache 变体只依赖当前 chunk 的 size 和 tcache_put 的宽松检查，因此是最容易实现的 overlap 原语之一。
- **前置原语**：需要一次对已分配 chunk 头部（`p[-1]`/`chunk+8`）的写能力——典型来源是堆溢出、off-by-one/null、UAF 编辑、越界写。没有这个写原语时无法改 size。
- **利用价值**：得到「返回指针不变、真实可写边界变大」的重叠块后，可以覆盖下一个 chunk 的 size 再二次 extend、改下一个已释放块的 fd 做 tcache poisoning、或覆盖相邻对象的函数指针/长度字段；后续按目标版本接 `__free_hook`/`__malloc_hook`/GOT/栈 ROP。
- **版本注意**：tcache 自 glibc 2.26 引入；2.32+ 的 safe-linking 会影响 tcache fd 的编码，但本卡只改 size、不依赖 fd 编码，机制仍成立。

## 触发条件

- 目标 glibc 启用 tcache（2.26+）。
- 存在对 chunk 头 `size` 字段的写原语（堆溢出/越界写/UAF 编辑）。
- 被改块与目标重叠对象在堆上相邻，且其 size 能被改到合法的 tcache bin 范围（0x20–0x410）。
- 后续能发起与改后 size 匹配的 `malloc` 请求，并且程序允许使用该重叠块。

## 利用步骤

1. 布置两个相邻 chunk：`p1 = malloc(0x80); p2 = malloc(0x20);`。
2. 通过溢出/越界写把 `p1` 的 size 从 0x91 改成 0xa1（`p1[-1] = 0xa1`），同时保证 `p1` 仍被视为已分配（`PREV_INUSE` 位保持）。
3. `free(p1)`：`_int_free` 按 0xa1 计算索引，把 `p1` 挂入 0xa0 的 tcache bin；tcache 不合并、不清 inuse 位。
4. `p1 = malloc(0x90)`：请求对应 0xa0 chunk，tcache 命中返回同一地址；此时 `p1` 的用户区覆盖到 `p2` 的头部。
5. 通过 `p1` 读写 `p2` 的 `size`/`prev_size` 或继续扩大重叠，转 tcache poisoning（改下一个空闲块的 fd 到目标地址）或直接覆写相邻对象。
6. 按目标版本接后续利用（`__free_hook`/`__malloc_hook`/GOT/栈 ROP），并在目标环境重算偏移。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>

int main()
{
    long long *p1 = malloc(0x80);   // chunk size 0x91
    long long *p2 = malloc(0x20);

    printf("addr is %p, size is %p\n", p1, (void *)p1[-1]);
    p1[-1] = 0xa1;                  // 改大自身 size：0x91 -> 0xa1
    free(p1);                       // 按 0xa1 进入 0xa0 tcache bin
    p1 = malloc(0x90);              // 同 bin 取回，用户区越过 p2 头部
    printf("addr is %p, size is %p\n", p1, (void *)p1[-1]);
    return 0;
}
```

```text
addr is 0x55d05c5fb260, size is 0x91
addr is 0x55d05c5fb260, size is 0xa1
```

说明：代码与文中 demo 一致，输出为文中截图（同一地址、size 0x91→0xa1）；未在本机复跑。

## 变体与关联

- [[binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook]]：改**相邻 chunk** 的 size 后 free 进入 unsorted、切分产生重叠；本卡改**当前 chunk 自身** size 并借 tcache 直接取回，触发路径与 bin 不同。
- [[binary-pwn-heap-glibc223-offbyone-size-extend-overlap-metadata-ptr-freehook]]：glibc 2.23（无 tcache）的 off-by-one size extend，走 unsorted/small bin；本卡是 tcache 时代的简化变体。
- [[binary-pwn-heap-tcache-poisoning-oob-overlap-books-environ-rop-orw]]：先用 OOB 扩 size 造 overlap 再做 tcache poisoning 的完整链；本卡是其「扩 size→取回→重叠」原子步骤的独立说明。
- 变体：改 size 后也可不 free，直接利用 `realloc` 或下一个 `free` 的合并逻辑制造不同 bin 的重叠；改大/改小取决于目标 bin。
- 边界：size 必须合法对齐（16 字节）且在 tcache 范围内；改成超大值会走 unsorted/大 bin 或触发检查；需要已分配块的头部写原语；程序若在 free 前校验 size 会失败。

## 检测与防御

- 检测：堆块 size 字段与 `malloc` 请求不匹配（size 字段异常大于已知分配大小）、tcache bin 中块的真实范围与相邻块重叠；glibc 的 `malloc(): corrupted top size`、`free(): invalid size` 等断言。
- 检测（利用侧取证）：进程堆内存出现「同地址块 size 被改大」、相邻 chunk 头部被用户数据覆盖；结合二进制中的溢出点定位。
- 防御：编译器栈/堆保护与安全分配器（Scudo/Hardened malloc）可检测部分 size 篡改；业务层所有写操作严格长度校验；glibc 升级并启用 tcache double-free key、safe-linking 等缓解（只提高后续利用成本，不阻止本原语）。
- 认知：这是原语级技术，最终危害取决于能否把重叠升级为任意地址分配/函数指针覆盖；单独重叠不构成 RCE。
