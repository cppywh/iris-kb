---
id: binary-pwn-heap-house-of-apple3-codecvt-gconv-fct-fsop
title: House of Apple 3：伪造 _IO_FILE->_codecvt 经 __libio_codecvt_in 调 __gconv_fct 控制执行流的 glibc FSOP
type: scenario
domain: binary
path: binary/pwn/heap
technique: house-of-apple3-codecvt-gconv-fct-fsop
aliases:
- House of Apple 3
- house of apple3
- _IO_wfile_underflow 控制执行流
- __libio_codecvt_in
- __gconv_fct
- _codecvt 伪造
- 高版本 glibc IO 攻击
- FSOP codecvt 链
tags:
- pwn
- heap
- glibc
- fsop
- io-file
- house-of-apple3
- codecvt
- gconv
- largebin-attack
- orw
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: glibc 2.23 -- 至今（原文「适用版本」）
verification:
  verified_by: verifier-V732
  verified_at: '2026-11-14T06:19:19+08:00'
  notes: 已对照原文与17图核对：_codecvt 0x98 偏移、__gconv_step->__fct 在 +0x28、vtable=_IO_wfile_jumps+8 使 __overflow 槽错位到 _IO_wfile_underflow、gs->__shlib_handle=0 绕 PTR_DEMANGLE、svcudp_reply+26 栈迁移、add rsp,0x18、ORW 读 flag 与截图一致；seccomp 仅 kill execve（放行 open/read/puts）。修正 _flags 表述（原文文字 ~(4|0x10)，实际 PoC/截图为 0）并注明 PoC 的 pl 从 A+0x10 写起。版本按原文「适用版本：glibc 2.23 -- 至今」设置。与 Apple2 卡（_wide_data/_wide_vtable→__doallocate）调用链与伪造结构不同，边界成立保留。未实测复跑 EXP。
---

## 一句话结论

House of Apple 3 是高版本 glibc 下与 House of Apple 2 并列的完整 FSOP 控制流打法：不改 `_wide_data` 的 `_wide_vtable`，而是伪造 `_IO_FILE` 0x98 偏移处的 `_codecvt`，让 `_IO_wfile_underflow → __libio_codecvt_in → DL_CALL_FCT(gs->__fct)` 调用到攻击者布置的 `__gconv_fct`，以 `rdi=伪造的 __gconv_step` 直接控制 RIP；只需一次任意地址写（通常 largebin attack）把 `_IO_list_all` 指向假 FILE，再由 `exit`/main 返回/`__malloc_assert` 触发 IO 刷新即可。

## 原理

- **入口**：把假 FILE 的 `vtable` 设为 `_IO_wfile_jumps+8`。`_IO_flush_all_lockp` 经 `_IO_OVERFLOW` 槽调用时，因 vtable 指针整体偏移 8 字节，`__overflow` 槽实际取到的是 `_IO_wfile_jumps` 的 `__underflow` 槽（即 `_IO_wfile_underflow`）；该指针仍落在 `__libc_IO_vtables` 段内，可通过 glibc 2.24+ 的 vtable 合法性检查。
- **`_IO_wfile_underflow` 的四个判断**：`_flags` 不能带 `_IO_EOF_SEEN(0x10)`/`_IO_NO_READS(0x4)`（原文方法文字写 `~(4|0x10)`；实际 PoC/截图里该位置是 chunk 头 `prev_size`=0、`_flags`=0，同样满足）；`_wide_data->_IO_read_ptr >= _wide_data->_IO_read_end`；进入转换分支需要 `fp->_IO_read_ptr < fp->_IO_read_end`。假 FILE 布置在 chunk 起始地址时，`+0x8` 是 chunk size、`+0x10` 是 main_arena 指针，天然满足 `read_ptr < read_end`，所以 `_wide_data` 可以保持默认（不伪造 wide vtable）。
- **`__libio_codecvt_in` 的调用**：`gs = codecvt->__cd_in.step`；取 `fct = gs->__fct`；只有 `gs->__shlib_handle != NULL` 才做 `PTR_DEMANGLE`（指针 mangling）。因此把 `gs->__shlib_handle` 置 0 即可跳过指针 guard，`gs->__fct` 直接是任意目标地址；`DL_CALL_FCT` 以 `fct(gs, &codecvt->__cd_in.step_data, ...)` 调用，**rdi 受控为 gs 指针**。
- **结构布局**：`_IO_FILE_plus` 的 `_codecvt` 在 0x98 偏移；`_codecvt` 内 `__cd_in.step` 指向 `__gconv_step`；`__gconv_step->__fct` 位于 +0x28。于是「假 FILE + 一层 codecvt 指针 + 一层 gconv_step」即可把控制流带到 `*(C+0x28)`。
- **为什么适用于高版本**：glibc 2.24 后 vtable 有段校验、2.34 后 hook 被移除，但 `__libc_IO_vtables` 段内偏移调用与 `__gconv_fct` 间接调用都未受额外保护，Apple3 因此从 2.23 一直可用到当前版本。
- **触发面**：`exit()` → `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp`；也可用 main 返回、`__malloc_assert`（内部 fflush(stderr)）触发。

## 触发条件

- 能控制一处任意地址写（典型 largebin attack 改 `_IO_list_all` 或直接改 stderr 指针）。
- 能触发 IO 流操作（exit / main 返回 / `__malloc_assert` 等）。
- 已泄露 libc 与 heap 地址（需要知道 `_IO_wfile_jumps`、`_IO_list_all` 等地址与可控堆地址）。

## 利用步骤

1. 泄露 libc 与 heap 基址（本题为 UAF+show 0x10 字节的常规泄露）。
2. 在可控堆块 A（作为假 `_IO_FILE_plus`）上按偏移布置：`_flags` 置 0 或 `~(4|0x10)`（确保不含 0x4/0x10 位，原文文字写 `~(4|0x10)`、实际 PoC/截图取 0）；`_IO_read_ptr/_IO_read_end` 满足 `read_ptr<read_end`（用 chunk 头自然满足）；`_chain`、`_lock`、`_wide_data` 保留可用默认/合法地址；`vtable=_IO_wfile_jumps+8`；`_codecvt=B`（可控堆地址）。
3. 在 B 上布置 `__cd_in.step=C`（可控堆地址）；在 C 上：`+0x0=0`（`__shlib_handle=NULL` 绕过 `PTR_DEMANGLE`），`+0x28=目标地址 D`（首个 gadget 或栈迁移入口）。若还想控制 `rsi`，则把 `_wide_data` 也伪造到可控堆。
4. 用 largebin attack 把 `_IO_list_all` 指向 A（或直接把 stderr 等活跃 FILE 指针改为 A）。
5. 退出/返回触发 `_IO_flush_all_lockp`，走到 `_IO_wfile_underflow → __libio_codecvt_in → *(C+0x28)`，以 `rdi=C` 进入攻击者布置的 gadget。
6. 后续可接栈迁移（如 `svcudp_reply+26`：`mov rbp,[rdi+0x48]; mov rax,[rbp+0x18]; call [rax+0x28]`，配合 `leave;ret`/`add rsp,0x18;ret` 到 ROP/ORW）。

## PoC

伪造链核心（偏移概念，完整 EXP 见原文）：

```python
# A = 假 _IO_FILE_plus 的 chunk 头；pl 从 A+0x10（用户数据，即 _IO_read_end 起）写入
pl  = p64(0) + p64(leave_ret) + p64(0) + p64(io_all - 0x20)   # +0x18 pivot 用；bk_nextsize 给 largebin attack
pl += p64(0) * 7 + p64(chain) + p64(0) * 3 + p64(lock) + p64(0)
pl += p64(chunk0 + 0xe0)          # _codecvt = B
pl += p64(wide_data)              # _wide_data 默认值即可
pl += p64(0) * 6 + p64(wfile + 8) # vtable：__overflow 槽错位到 _IO_wfile_underflow
pl += p64(chunk0 + 0xf0)          # B -> C（__gconv_step）
pl += p64(0) * 6 + p64(magic_gadget)  # C+0x28 = 首个 gadget（rdi=C）
```

原文整链：`choice(5)`（exit）→ `__run_exit_handlers → _IO_cleanup → _IO_flush_all_lockp → _IO_wfile_underflow → __libio_codecvt_in → svcudp_reply+26 → leave_ret 栈迁移 → add rsp,0x18;ret → ORW` 读出 `flag{...}`。例题 `pwn_one`：6–10 的 key 决定 largebin 大小（0x660–0x1540）、delete 存在 UAF、仅一次 edit、仅一次 0x10 字节 show、seccomp 只允许 open/read/puts，故用 ORW 而非直接 getshell。

## 变体与关联

- roderick 原方法还有两条链：`_IO_wfile_underflow_mmap` 与 `_IO_wfile_sync` 控制执行流，均通过伪造 vtable 与 `_codecvt` 完成；本条是 `_IO_wfile_underflow` 链。
- 与 House of Apple 2 的区别：Apple2 伪造 `_wide_data`/`_wide_vtable`，靠 `_IO_wfile_overflow`/`_IO_wdoallocbuf` 调用 `_wide_vtable->__doallocate`；Apple3 改 `_codecvt` 走 `__gconv_fct`，可保持 `_wide_data` 默认，但需要多一层 `__gconv_step` 伪造与 `__shlib_handle=0` 绕过指针 mangling。库内对照：`binary-pwn-heap-house-of-apple2-source-analysis-largebin-system`、`binary-pwn-heap-house-of-apple2-chunk-header-svcudp-reply-xdr-ops-orw`。
- 收尾技巧与本库 Apple2 例题卡共用 `svcudp_reply+26` magic gadget（`rdi+0x48 → rbp+0x18 → call [rax+0x28]`）。
- largebin attack 改 `_IO_list_all` 的通用前置见 `binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass`。

## 检测与防御

- 二进制侧：开启 Full RELRO + 新版 glibc 只能提高门槛，不能消除 FSOP——该链不依赖 hook 与可写 vtable 段，需保证无 UAF/无任意写（本题根因是 delete 未清指针且 edit 后可重复使用）。
- 堆利用检测：对 largebin `bk_nextsize` 写、`_IO_list_all` 指向堆等异常做运行时监控；现代 glibc 的 tcache key、safe-linking 只增加泄露成本。
- 比赛/服务侧：seccomp 限缩不能阻止控制流劫持，只能限制后续 ROP 能力。
