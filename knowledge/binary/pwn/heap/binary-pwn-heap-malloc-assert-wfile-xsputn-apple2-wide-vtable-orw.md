---
id: binary-pwn-heap-malloc-assert-wfile-xsputn-apple2-wide-vtable-orw
title: printf 触发的 House of Apple2：__malloc_assert→__fxprintf→_IO_wfile_xsputn→_IO_wfile_overflow→_wide_vtable 劫持，top chunk size 破坏与 close(0) ORW
type: scenario
domain: binary
path: binary/pwn/heap
technique: malloc-assert-wfile-xsputn-apple2
aliases:
- malloc_assert 触发 House of Apple2
- __fxprintf 宽字符 IO 链
- _IO_wfile_xsputn
- _IO_wdefault_xsputn
- top chunk size 触发 sysmalloc
- house of cat 例题
- close(0) ORW
tags:
- pwn
- heap
- glibc
- fsop
- house-of-apple2
- io-file
- wide-data
- malloc-assert
- fxprintf
- orw
- seccomp
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: glibc 2.23 至今（原文适用版本标注）
verification:
  verified_by: verifier-V736
  verified_at: '2026-11-14T06:42:43+08:00'
  notes: 已对照原文与23图核对：图16 house of cat seccomp 白名单(open/close/mmap/brk/getrandom，read 仅 fd0、write 仅 fd1)；图17 svcudp_reply+26 三条指令；图18 add rsp,0x18/ret 与 pop rdi/ret；图19-22 close(0,pipe)→open('./flag')→read(0)→write(1) syscall 现场；图23 读出 flag；图01-15 pwn_one 同源链(仅禁 execve，exit→_IO_flush_all_lockp call [rax+0x18]→_IO_wfile_overflow，图15 读 flag)。已修正两处原理错误：①_IO_wdoallocbuf 源码为 if(_IO_buf_base) return，故 _buf_base 必须为 0（原文‘!=0’系笔误），与 write_base==0 同向；②largebin attack 把 top size 覆盖为堆指针字节形成的 0x55，PREV_INUSE 位为 1，__malloc_assert 实因 old_end 不按页对齐失败，原文与草稿‘清 PREV_INUSE’说法删除。affected_versions 按原文‘适用版本 glibc 2.23 至今’设置。dedup：top 相关候选均为 exit/_IO_list_all 触发的 apple2 卡或 stderr/system、chunk-header/xdr_ops、house-of-cat wfile-seekoff(+0x18 槽)、apple3 codecvt/gconv、kiwi sync/setcontext，触发点、伪造对象与 sink 槽均不同链；pwn_one 例题按同链跳过合理。未运行任何 exp；frontmatter 无 sources/source_url（全库惯例）。
---

## 一句话结论

当题目不走 `exit` 的 `_IO_cleanup` 路径时，可把 House of Apple2 的触发点换到 `malloc` 断言：用 largebin attack 改小 top chunk size（使其 old_end 不按页对齐），使下一次大分配进入 `sysmalloc → __malloc_assert → __fxprintf`，printf 处理宽字符流时经 `__vfprintf_internal → _IO_wfile_xsputn → _IO_wdefault_xsputn → _IO_wfile_overflow`，再由 `_IO_wdoallocbuf` 调用伪造 `_wide_vtable+0x68` 槽里的 magic gadget；配合把 `stderr` 全局指针劫持为堆上伪造的 `_IO_FILE_plus`、栈迁移与 `close(0)` 后的 ORW，可在 seccomp 沙箱下读出 flag。

## 原理

- **为什么选 malloc_assert**：house of apple2 常规触发是 `exit → _IO_cleanup → _IO_flush_all_lockp` 遍历 `_IO_list_all`；若程序不调用 `exit` 或希望从分配路径触发，`sysmalloc` 失败时的 `__malloc_assert` 是稳定替代——它内部调用 `__fxprintf(NULL, "...")`，必然走到 stdio 输出逻辑。
- **为什么 printf 能走到 apple2 链**：`__malloc_assert → __fxprintf → locked_vfxprintf → __vfprintf_internal`，格式化宽字符流时调用 `_IO_wfile_xsputn → _IO_wdefault_xsputn → _IO_wfile_overflow`。此时 `stderr` 已被 largebin attack 改成堆上伪造的 `_IO_FILE_plus`，主 vtable 设为合法的 `_IO_wfile_jumps`（绕过 `IO_validate_vtable`），于是进入 apple2 的 `_IO_wfile_overflow`。
- **`_IO_wfile_overflow` 的两个分支条件**：`f->_flags & _IO_NO_WRITES == 0`；`f->_flags & _IO_CURRENTLY_PUTTING == 0` 且 `f->_wide_data->_IO_write_base == 0` 时调用 `_IO_wdoallocbuf(f)`。
- **`_IO_wdoallocbuf` 的条件与 sink**：源码为 `if (fp->_wide_data->_IO_buf_base) return;`，即 `_IO_buf_base == 0` 才继续（与 wfile_overflow 的 `_IO_write_base == 0` 同向，伪造结构中这两个字段都必须置 0；原文所写「!= 0」为笔误）；`fp->_flags & _IO_UNBUFFERED == 0` 时执行 `_IO_WDOALLOCATE(fp)`，即 `*(fp->_wide_data->_wide_vtable + 0x68)(fp)`——`_wide_vtable` 没有 vtable 合法性校验，是控制流劫持点。
- **伪造对象图**：`_IO_FILE_plus`（chunk0）中 `_flags=0`、`_IO_write_base=0`、`_IO_buf_base=0`、`_lock` 指向合法锁、`_mode=-1`、`vtable=_IO_wfile_jumps`、`_wide_data=chunk0+0xe0`；伪造 `_IO_wide_data` 的 `_wide_vtable=chunk0+0xe0+0xe8` 指向伪造 `_IO_jump_t`，其 `__doallocate` 槽放 magic gadget（如 `svcudp_reply+26`：`mov rbp,[rdi+0x48]; mov rax,[rbp+0x18]; lea r13,[rbp+0x10]; ...; call [rax+0x28]`），后续接 ORW。
- **top chunk size 破坏**：用 largebin attack 把 top chunk 的 size 覆盖成堆指针字节形成的极小值（原文示例为 0x55），使下一次 `calloc(0x468)` 超出 top 时进入 `sysmalloc`；此时 `old_end`（top+size）不再按页对齐，`__malloc_assert` 中的对齐断言 `((unsigned long)old_end & (pagesize - 1)) == 0` 失败并进入 `__fxprintf`。
- **close(0) 的原因**：seccomp 禁止 execve，需要 ORW；先把 fd 0 关闭，后续 `open("./flag")` 会返回 0，`read(0, ...)` 即可读 flag，省去猜测/占用其他 fd。
- **栈迁移**：magic gadget 通过 `_wide_vtable` 槽被调用时 `rdi`/`rbp` 均指向伪造结构，可借 `add rsp,0x18; ret`、`leave; ret` 把栈迁到堆上预先布置的 ORW 链。

## 触发条件

- glibc 2.24+ 且 `_wide_vtable` 未加校验（house of apple 系列适用 2.23 至今），`_IO_FILE`/`_IO_wide_data` 偏移与目标 libc 匹配。
- 具备任意地址写/堆 UAF（典型 largebin attack），可同时改写 `stderr` 全局指针与 top chunk size。
- 已知 libc 基址与堆地址；可触发一次超出 top 的大分配（示例 `calloc(0x468)`）。
- 目标开启 seccomp 时需要 ORW 而非 one_gadget；未开沙箱可直接把 `__doallocate` 槽换成 one_gadget。

## 利用步骤

1. 用 UAF/show 泄露 libc 与 heap 地址（示例通过 unsortedbin/largebin 残留指针与堆指针计算基址）。
2. 在可控堆块中伪造 `_IO_FILE_plus`、`_IO_wide_data`、`_IO_jump_t` 三层结构，`vtable=_IO_wfile_jumps`、`_wide_vtable` 指向假跳表、`__doallocate=magic_gadget`，并在其后布置 ORW 链（open/read/write，先 close(0)）。
3. 第一次 largebin attack 把 `stderr` 全局指针改成伪造 FILE 的堆地址（示例：`bk_nextsize = stderr-0x20`）。
4. 第二次 largebin attack 把 top chunk size 覆盖成极小值（示例 0x55，使 old_end 不按页对齐而触发 `__malloc_assert`）。
5. 发起超过 top 的分配（示例 `add(10, 0x468)`）触发 `sysmalloc → __malloc_assert → __fxprintf` 进入 apple2 链。
6. magic gadget 调用后栈迁移到堆上 ORW：`close(0) → open("./flag") → read(0, buf, 0x50) → write(1, buf, 0x50)` 输出 flag。

## PoC

伪造对象图与 ORW（节选，偏移按目标 libc 调整）：

```python
# fake _IO_FILE_plus -> _wide_data -> _IO_jump_t -> magic_gadget -> ORW
pl  = p64(0)*7                      # _flags / read / write 等
pl += p64(orw_addr)                 # _IO_save_base = './flag' 地址
pl += p64(0)*7
pl += p64(lock)                     # _lock 指向合法锁
pl += p64(0)*2
pl += p64(chunk0 + 0xe0)            # _wide_data
pl += p64(0)*6
pl += p64(wfile)                    # vtable = _IO_wfile_jumps
pl += p64(0)*0x1c                   # fake _IO_wide_data
pl += p64(chunk0 + 0xe0 + 0xe8)     # _wide_vtable = fake _IO_jump_t
pl += p64(0)*0xd
pl += p64(magic_gadget)             # __doallocate -> svcudp_reply+26
pl += orw                           # close(0); open; read; write

# largebin attack 1: stderr -> fake FILE
pll = p64(libc_base+0x21a0d0)*2 + p64(heap_base+0xfc0) + p64(stderr-0x20)
edit(0, pll)

# largebin attack 2: top chunk size -> 0x55
plll = p64(chunk8+0x30)+p64(libc_base+0x21a0e0)+p64(chunk8+0x30)+p64(top_chunk_3-0x20)
edit(4, plll)

# 触发 sysmalloc/__malloc_assert -> __fxprintf -> wfile_xsputn -> apple2
add(9, 0x450, b'a')
```

## 变体与关联

- 常规 `exit` 触发的 house of apple2（`_IO_cleanup → _IO_flush_all_lockp`）见 [[binary-pwn-heap-house-of-apple2-source-analysis-largebin-system]]；同 magic gadget 的部分覆盖与 xdr_ops 变体见 [[binary-pwn-heap-house-of-apple2-chunk-header-svcudp-reply-xdr-ops-orw]]。
- 同为 `__malloc_assert` 触发但走 `_IO_wfile_seekoff` 的 house of cat 链见 [[binary-pwn-heap-house-of-cat-wfile-seekoff-wide-vtable-bypass-vtable-check]]；走 `_IO_file_sync + setcontext` 的 house of kiwi 链见 [[binary-pwn-heap-house-of-kiwi-malloc-assert-file-jumps-sync-setcontext]]。
- 未开 seccomp 时可把 `__doallocate` 槽直接换成 one_gadget，省去 ORW 与栈迁移。

## 检测与防御

- 对 CTF：升级到对 `_IO_wide_data`/宽字符路径有额外校验的 glibc 版本，或禁用不必要的大分配断言路径；题目可开 full RELRO/PIE/canary 提高泄露难度，但无法从根本上阻止任意写后的 IO 链。
- 对现实程序：修复堆溢出/UAF 根因；限制 `stderr` 等 libc 全局指针被改写的原语；开启 CFI/堆加固与 seccomp 之外的内核缓解。
- 取证/调试视角：崩溃栈出现 `__malloc_assert → __fxprintf → __vfprintf_internal → _IO_wfile_xsputn` 且 `stderr` 指向堆地址时，高度疑似此类利用。
