---
id: code-analysis-dynamic-tracing-kernel-gdb-struct-page-splice-tracking
title: 内核页缓存写原语动态验证：GDB 在 copy_page_to_iter_pipe 保存 struct page，在 pipe_write 对比 buf->page 确认写入同一页
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: kernel-gdb-struct-page-identity-tracking
aliases:
- struct page 指针跟踪
- splice 页关联验证
- pipe_write 断点调试
- 页缓存写原语验证
- Dirty Pipe 动态跟踪
- pwndbg 内核断点
tags:
- code-analysis
- dynamic
- tracing
- kernel
- gdb
- qemu
- pwndbg
- splice
- pipe
- page-cache
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V784
  verified_at: '2026-11-14T20:41:14+08:00'
  notes: 已对照原文与图04-10核对：prepare_pipe 阶段 chars=0、16 个 pipe buffer flags=16；splice 后 pipe_write 处 chars=56，buf->page 与 copy_page_to_iter_pipe 保存的 $my_page 均为 0xfffffea00000af9c0。按截图修正 PoC 断点为 fs/pipe.c:445/452（原稿 b pipe_write 停在函数入口时 chars/buf 未就绪）。未设 affected_versions。
---

## 一句话结论

调试 splice/页缓存类内核漏洞时，可以在 QEMU `-s` + GDB 下于 `copy_page_to_iter_pipe` 断点处把挂入管道的 `struct page *` 存入 convenience 变量（`set $my_page=page`），继续到 `pipe_write` 的合并写分支断点处 `p buf->page` 与 `p $my_page` 对比：两者地址一致即证明 `write()` 的数据落到了 `splice()` 挂入的同一个文件页缓存页；这是验证 Dirty Pipe（CVE-2022-0847）等页缓存写原语是否按预期命中的通用方法。

## 原理

- **要证明什么**：Dirty Pipe 类漏洞的利用核心是「对管道 write 的数据进入 splice 挂入的 file page」，而不是新分配匿名页。仅看源码容易停在「理论上应该进入合并写分支」，动态调试则用 `struct page` 指针同一性给出直接证据。
- **page 指针同一性**：`splice()` 由 `copy_page_to_iter_pipe()` 把文件页的 `struct page *` 写入 `pipe_buffer->page`；同一物理页在任意路径中都是同一个 `struct page` 地址，因此比较两个断点处的指针即可判断是否同一页，无需读内容。
- **为什么要用 convenience 变量**：`page` 是局部变量，离开函数作用域后不可再 `p page`；GDB 的 convenience 变量（`$my_page`）在上下文切换后仍保留，可在另一个函数 `pipe_write` 中比较。
- **分支命中验证**：`pipe_write` 中 `chars = total_len & (PAGE_SIZE-1)`，当单次写入不是 4096 整数倍且管道非空时进入合并写分支（`if (chars && !was_empty)`），只有该分支才会用 `buf->flags & PIPE_BUF_FLAG_CAN_MERGE` 判断并 `copy_page_from_iter(buf->page, offset, chars, ...)`。
- **前置条件验证**：还可以用 GDB 循环打印 `pipe->bufs[i]->flags`，确认所有 pipe buffer 都是 0x10（`PIPE_BUF_FLAG_CAN_MERGE`），即 `prepare_pipe()` 的「填满再清空」确实污染了 flags。
- 该方法不依赖具体漏洞：凡是通过 `splice` + 管道写页缓存的内核原语（Dirty Pipe、self-writing pipe、splice 外部页 CRC 等）都可用同一套断点与指针对比。

## 触发条件

- 有可调试的内核：带调试信息编译（`Compile the kernel with debug info`、`Generate dwarf4 debuginfo`、`Provide GDB scripts for kernel debugging`）或用 `vmlinux-to-elf` 还原符号。
- QEMU 以 `-s`（或 `-s -S`）启动内核，宿主机有 gdb/pwndbg。
- 能运行触发 `splice` + `write` 的 PoC（如 Dirty Pipe exp）。
- 实验环境；仅限授权测试与研究。

## 利用步骤

1. 按 [[binary-pwn-kernel-qemu-initramfs-gdb-workflow]] 准备内核与调试环境：内核开启 dwarf4/GDB 脚本，QEMU `-s` 启动，GDB 加载 `vmlinux` 符号并 `target remote :1234`。
2. 在 `copy_page_to_iter_pipe` 下断点（`b copy_page_to_iter_pipe`），运行 PoC 到 `splice()` 调用处停下。
3. 保存挂入管道的页：`p page` 取得 `struct page *`，`set $my_page=page`；可 `bt` 确认调用链为 `copy_page_to_iter_pipe <- shmem_file_read_iter <- do_splice`。
4. 继续执行到 `pipe_write` 的合并写判断处（原文在 `fs/pipe.c:445` 即 `if (chars && !was_empty)` 处下断点）；`p chars` 应非 0（写入长度非页整数倍）并进入该分支，确认命中的是合并写路径。注意不要停在 `pipe_write` 函数入口——入口处 `chars`/`buf` 尚未计算。
5. 对比指针：`p buf->page` 与 `p $my_page`，地址相同即证明 `write()` 将写入 splice 挂入的 file page。
6. 可选：在 `prepare_pipe()` 完成后执行 `set $i=0` + `while( $i < 16 )` 循环打印 `pipe->bufs[$i++]->flags`，应全部为 16（0x10）。
7. 结合 `xxd`/宿主侧读取确认页缓存内容变化，完成「原语成立」的完整证据链。

## PoC

```gdb
# 阶段 1：splice 挂入文件页时保存 struct page 指针
pwndbg> b copy_page_to_iter_pipe
pwndbg> continue
pwndbg> p page
$1 = (struct page *) 0xfffffea00000af9c0
pwndbg> set $my_page=page
pwndbg> bt
#0  copy_page_to_iter_pipe (...)
#1  copy_page_to_iter (...) at lib/iov_iter.c
#2  shmem_file_read_iter (...)
#4  generic_file_splice_read (...) at fs/splice.c:311
#5  do_splice (...) at fs/splice.c:1093

# 阶段 2：pipe_write 合并写分支验证落到同一页
pwndbg> b fs/pipe.c:445       # chars 合并写判断处（pipe_write+89）
pwndbg> b fs/pipe.c:452       # 分支内 pipe_buf_confirm / copy 前（pipe_write+1070）
pwndbg> continue
pwndbg> p chars
$2 = 56                     # 非页整数倍，进入合并写分支
pwndbg> continue
pwndbg> p buf->page
$3 = (struct page *) 0xfffffea00000af9c0
pwndbg> p $my_page
$4 = (struct page *) 0xfffffea00000af9c0   # 与 splice 挂入的页一致

# 可选：确认 16 个 pipe buffer 的 flags 均被污染为 CAN_MERGE
pwndbg> set $i=0
pwndbg> while( $i < 16 )
 >print pipe->bufs[$i++]->flags
 >end
$40 = 16
...
$55 = 16
```

## 变体与关联

- 环境搭建见 [[binary-pwn-kernel-qemu-initramfs-gdb-workflow]]；系统调用级定位可配合 [[code-analysis-dynamic-tracing-ftrace-function-graph-syscall-error-locate]]，本卡关注结构体/页指针级证据。
- 同一手法可用于验证 [[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]]、[[binary-pwn-kernel-splice-external-page-crc-commit-page-cache-write]] 等 splice/pipe 系原语，以及 [[pentest-privilege-escalation-dirtypipe-cve-2022-0847-msf-root]] 的实际命中情况。
- 变体：无符号时用 `vmlinux-to-elf` 提取符号；KASLR 开启时用 `nokaslr` 或先取内核基址再下断点。
- 边界：断点会显著改变时序，对竞态类漏洞（Dirty COW 等）可能干扰命中，需改用硬件断点/日志点或 `commands` 静默打印；该方法只证明原语，不替代最终危害验证。

## 检测与防御

- 本卡是研究与调试工作流，不直接构成生产攻击面。
- 生产环境应限制 QEMU/KVM 调试接口（`-s` 端口）与 GDB/ptrace 权限；对内核符号/调试包的访问做最小化。
- 防守方可借鉴同一思路：用 eBPF/kprobe 监控 `pipe_write` 合并写路径与 `splice` 来源为只读文件的调用组合，作为 Dirty Pipe 类攻击的运行期检测。
