---
id: binary-pwn-kernel-dirtypipe-page-cache-not-dirty-volatile-overwrite
title: Dirty Pipe 覆写只改 page cache 不置脏页：pipe_write 不调用 set_page_dirty，sync/writeback 不回写，drop_caches 或重启后文件恢复
type: scenario
domain: binary
path: binary/pwn/kernel
technique: dirtypipe-page-cache-dirty-flag-volatility
aliases:
- Dirty Pipe 易失性
- Dirty Pipe 不落盘
- pipe_write 不置脏页
- set_page_dirty 断点
- drop_caches 恢复文件
- page cache 覆写 writeback
tags:
- kernel
- dirtypipe
- cve-2022-0847
- page-cache
- writeback
- pipe
- splice
- forensics
- code-analysis
cve:
- CVE-2022-0847
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:12:30+08:00'
  notes: 已对照原文核对：copy_page_to_iter_pipe 不初始化 pipe_buffer->flags 致 CAN_MERGE 残留、pipe_write 合并写直接 copy_page_from_iter 改页缓存、GDB 显示普通写走 generic_file_write_iter 并命中 set_page_dirty 而 pipe_write 不命中、sync 后仍为篡改内容、drop_caches 后恢复原文件均与原文/截图一致；CVE-2022-0847 正确。未验证点：未实际复现；原文只给分析源码 Linux 5.8.1 未给受影响区间故未设 affected_versions，防御段修复版本 5.16.11/5.15.25/5.10.102 为通用知识。
---

## 一句话结论

Dirty Pipe（CVE-2022-0847）通过 `splice()` 把目标文件页缓存挂到管道、再用 `write()` 走 `pipe_write` 的合并写分支直接改页缓存；这条路径**不会调用 `set_page_dirty()`**，被改的页始终是 clean 页，writeback 只回写 dirty 页，所以 `sync` 不会把篡改写回磁盘——用 `echo 1 > /proc/sys/vm/drop_caches` 丢弃缓存或重启后，文件立即恢复原内容；该覆写是内存内、易失的。

## 原理

- **两条写入路径的差异**：普通文件写走 `vfs_write → new_sync_write → file->f_op->write_iter`（普通文件为 `generic_file_write_iter`）→ `generic_perform_write → ... → set_page_dirty`，页被标记为 dirty，writeback 会落盘。
- **Dirty Pipe 走 pipe_write**：攻击者先 `splice(file_fd, ..., pipe_fd, ...)` 让 `pipe_buffer->page` 指向目标文件的 page cache 页，再对管道 `write()`；此时 `file->f_op->write_iter` 是 `pipe_write`，命中 `if (chars && !was_empty)` 合并写分支后直接 `copy_page_from_iter(buf->page, ...)` 改页缓存，整个过程没有任何 `set_page_dirty` 调用。
- **clean 页不参与 writeback**：内核 writeback 只处理 dirty 页；页缓存被改却仍是 clean 状态，`sync`/`fsync`/后台回写都不会把它写入磁盘。
- **drop_caches/重启能恢复**：`echo 1 > /proc/sys/vm/drop_caches` 丢弃 clean 的 page cache（dirty 页不会被丢），下次读取重新从磁盘加载原文件；重启清空全部缓存，同样恢复原内容。
- **为什么仍然有攻击价值**：在被丢弃/重启之前，所有读该文件的进程都从 page cache 取到篡改后的内容——覆写 SUID 程序、`/etc/passwd` 等并立即执行/读取即可提权或绕过认证；只是不能把篡改持久化到磁盘。
- **连带限制**：覆写不能改变文件大小、不能跨页边界（只能在页内已有偏移之后写），因此适合改页内已有内容而非追加。
- **取证含义**：磁盘上的文件与文件系统元数据从未被修改；对运行中的主机做「磁盘哈希 vs 现读内容」比对会出现不一致，而重启/drop_caches 后磁盘与内存都恢复一致，篡改痕迹消失，只能靠易失内存/日志分析。

## 触发条件

- 内核在 Dirty Pipe 影响范围内（5.8 起引入，修复前的版本），`pipe_buffer->flags` 可被污染为 `PIPE_BUF_FLAG_CAN_MERGE`。
- 攻击者对目标文件有读权限（splice 需要可读 fd），无需写权限。
- 目标文件页在覆盖期间保持在 page cache 中（未被 drop_caches/内存压力回收）。
- 验证易失性需要能执行 `sync` 与写 `/proc/sys/vm/drop_caches`（root）或重启。

## 利用步骤

1. 运行 Dirty Pipe PoC：先填满并清空管道污染 flags，`splice()` 目标文件页到管道，再 `write()` 篡改页缓存内偏移之后的数据。
2. 读取文件确认内容已变（例如 `test` 从 `aaaa...` 变为 `aaaabbbb...`）。
3. 执行 `sync`，再次读取仍是篡改后内容——sync 不落盘。
4. 执行 `echo 1 > /proc/sys/vm/drop_caches`（或重启），再次读取恢复原内容，证明磁盘从未被修改。
5. 可用 GDB 验证：普通文件写入断点 `set_page_dirty` 会命中，调用栈为 `generic_file_write_iter → generic_perform_write → ... → set_page_dirty`；对管道写入时 `file->f_op->write_iter` 显示为 `pipe_write`，`set_page_dirty` 始终不命中。

## PoC

```text
before exploit:  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
after exploit:   aaaabbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
after sync:      aaaabbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
# 手动 sync 后读取仍为篡改内容
$ cat test
aaaabbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
# 丢弃 clean page cache 后恢复原文件
# echo 1 > /proc/sys/vm/drop_caches
$ cat test
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

```gdb
# 正常文件写：命中断点，栈帧含 generic_file_write_iter/set_page_dirty
pwndbg> p file->f_op->write_iter
$ = ... <generic_file_write_iter>
pwndbg> b set_page_dirty
# Dirty Pipe 写：write_iter 为 pipe_write，set_page_dirty 不命中
pwndbg> p file->f_op->write_iter
$ = ... <pipe_write>
```

## 变体与关联

- **变体**：需要持久化时，攻击者必须另找会置脏页的原语（如直接写磁盘设备、利用其它可写路径），或在缓存被回收前完成提权/窃取。
- **变体**：容器共享镜像层场景下，同一主机内其它容器读到被污染的页缓存，但回收/重启后恢复（见容器逃逸卡）。
- **关联**：[[pentest-privilege-escalation-dirtypipe-cve-2022-0847-msf-root]]（Dirty Pipe 提权利用与影响版本）、[[code-analysis-dynamic-tracing-kernel-gdb-struct-page-splice-tracking]]（GDB 验证 pipe_buffer 页同一性的方法）、[[cloud-container-dirtypipe-shared-image-layer-cross-container-file-tamper]]、[[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]]（pipe_buffer 页级原语）。
- **边界**：不同内核版本 pipe_write/writeback 实现可能变化；本结论针对原文分析的 Linux 5.8.1 源码路径，验证时以目标内核行为为准。

## 检测与防御

- **防御**：及时修复 Dirty Pipe（5.16.11 / 5.15.25 / 5.10.102 等修复版本）；限制普通用户对敏感文件的读权限可降低可利用面。
- **取证/检测**：对疑似被 Dirty Pipe 篡改的主机，磁盘哈希与现读内容不一致且 `drop_caches`/重启后恢复，是典型特征；检查 `splice`+管道写入行为、pipe_buffer flags 被置 0x10 的痕迹；易失内存取证优先，重启前保存内存镜像。
- **加固**：开启内核完整性监控与只读文件系统；对 SUID 程序与 `/etc/passwd` 做运行时完整性校验（但需注意校验读到的是被污染的页缓存）。
