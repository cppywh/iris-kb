---
id: binary-pwn-heap-global-freed-flag-offbyone-double-free
title: 全局释放标志 off-by-one 重置：read 5 字节进 char[4] 让同一块二次 free（菜单堆题）
type: scenario
domain: binary
path: binary/pwn/heap
technique: global-freed-flag-offbyone-double-free
aliases:
- read 5 进 char[4]
- nptr 一字节溢出
- 释放标志重置
- 重复释放检查绕过
- 全局 freed flag double free
tags:
- pwn
- heap
- glibc223
- double-free
- off-by-one
- global-variable
- menu
- fastbin-dup
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V745
  verified_at: '2026-11-14T09:25:08+08:00'
  notes: 已对照原文核对：read(0,nptr,5) 第5字节覆写相邻 freed 标志（0x...30B8）、五次分配/两次 free 顺序、fastbin 0x70 A->B->A 环与原文及图 03/04/09 一致；PoC 未在本机执行，地址与索引随题目布局变化。
---

## 一句话结论

菜单堆题里若 `read(0, nptr, 5)` 把 5 字节读进全局 `char nptr[4]`，多出的第 5 字节会覆盖紧邻的全局「已释放」标志；把该标志改回非零后再次 delete 同一索引，就能绕过程序自己的重复释放检查，使同一 chunk 被 free 两次并进入 fastbin dup 等后续利用。

## 原理

- 全局输入缓冲区按声明只有 4 字节（如 `.bss` 中的 `char nptr[4]`），但 `read(0, nptr, 5)` 允许写入 5 字节；在小端布局下，第 5 字节正好落在紧随其后的下一个全局变量上，覆盖它的最低字节。`atoi(nptr)` 只解析前 4 字节数字，不影响功能选择，溢出因此容易被忽略。
- 该程序为每个 testament 索引维护一个全局 dword 作为「是否已删除」标志：delete 时先检查标志非零，`free()` 后把标志置 0，重复删除会被 abort 拦下。
- 第一次 free 后标志为 0；此时从菜单再次调用 `read_input()` 并输入 5 个字符（如 `12345`），最后一字节（`0x35`）写入标志的最低字节，使其变为非零值。第二次 delete 通过检查，同一指针被再次 `free()`。
- glibc 自身的 fastbin 快速路径只比较「本次 free 的 chunk 是否等于当前 fastbin 链表头」，因此两次 free 之间需插入对另一个同尺寸块的 free；链上出现 `A -> B -> A` 的环，即 fastbin dup。之后通过 UAF 改写 fd 可把分配引到任意地址（`__malloc_hook`、GOT 等）。
- 为什么成立：程序的重复释放防护依赖一个纯用户态、可被相邻缓冲区溢出污染的全局标志；一旦标志被重置，`free()` 的重复调用就不再受程序控制，剩下的只是 glibc 2.23 fastbin 双 free 检查的常规绕过。

## 触发条件

- 程序用全局固定长度缓冲区接收菜单输入，`read`/`recv` 长度比缓冲区多 1 字节，且缓冲区紧邻一个控制删除语义的全局标志。
- delete 采用「检查标志 → free → 清标志」模式，且 free 后不清空对象指针（残留 UAF 指针可继续被 delete）。
- glibc 带 fastbin（2.23 等无 tcache 版本最直接；有 tcache 时同样可构成 tcache dup，但需处理 key 检查）。
- 程序允许创建足够多的对象，使目标索引的释放标志落在输入缓冲区之后；可在两次 free 之间再 free 一个同尺寸块。

## 利用步骤

1. 逆向确认全局布局：`nptr[4]` 后面紧跟按索引排列的 freed 标志数组；确认 delete 分支的检查顺序和 `read` 长度。
2. 创建多个 testament，使目标索引（原文为第 5 个，索引 4）对应一个 fastbin 尺寸的块（如请求 0x60 → chunk 0x70）；另建一个同尺寸块用于插入 free。
3. 第一次 delete 目标索引，标志清 0、块进 fastbin。
4. delete 另一个同尺寸块，使 fastbin 头不再是目标块。
5. 回到菜单输入 5 个字符（例如 `12345`），第 5 字节写入目标索引标志的最低字节，使其非零。
6. 再次 delete 目标索引，第二次 `free()` 成功；fastbin 出现 `A -> B -> A` 环，后续用 UAF/edit 改写 fd 完成 fastbin dup 任意分配。

## PoC

```text
# 菜单编号为示意（1=new 2=show 3=edit 4=delete），索引 4 即第 5 个对象
new(4)              # 请求 0x60，chunk 0x70，释放标志为 freed[4]
new(3)              # 同尺寸块，用于插入一次 free
delete(4)           # 第一次释放：freed[4] = 0
delete(3)           # fastbin 头换成另一块
# 主菜单输入 5 字节，nptr[4] 覆写 freed[4] 低字节
menu(b"12345")      # atoi 取前 4 字节，第 5 字节 0x35 写入 freed[4]
delete(4)           # 检查通过，同一 chunk 二次 free
```

```text
# 原文 pwndbg 验证（输入 12345 后）
pwndbg> x/2xw 0x5555556030B4
0x5555556030b4: 0x3433320a      0x00000035   # 0x...30B8 处的标志被写成 0x35
pwndbg> fastbins
0x70: 0x5555556050b0 —▸ 0x555555605120 ◂— 0x5555556050b0   # A -> B -> A
```

说明：PoC 按原文交互流程整理，未在本机执行；地址与索引随题目布局变化。

## 变体与关联

- 变体：`read` 长度比缓冲区多 1 是常见来源；若缓冲区与标志不同地址，也可用字符串复制截断、索引数组越界等达到同样「重置标志」效果。
- 变体：有 tcache 的 glibc 中同样可二次 free，但需先填满/绕过 tcache key 或改用 tcache dup 路线。
- 关联：[[binary-pwn-heap-glibc223-uaf-fastbin-dup-malloc-hook-realloc-onegadget]]（fastbin dup 打 `__malloc_hook` 的后续链）、[[binary-pwn-heap-delete-compaction-stale-slot-fastbin-dup]]（另一种保留 stale 槽的 double free 入口）、[[binary-pwn-heap-stale-slot-create-failure-uaf]]（全局槽残留造成 UAF）。
- 边界：标志被彻底清零且无相邻可写全局变量、delete 后指针置空、或 free 前有完整性校验时，需要换其他原语。

## 检测与防御

- 检测（CTF/审计视角）：全局缓冲区声明长度与 `read` 长度不一致；释放标志与输入缓冲区相邻；delete 只依赖标志而不校验指针本身；fastbin 链出现环。
- 防御：按缓冲区实际大小读取，使用 `fgets`/带长度校验的封装；释放标志与输入缓冲区分区放置并加保护字段；free 后立即置空指针；开启 ASan/FORTIFY，开启 glibc 的 double free 检测（默认已有）并关注其报错日志。
