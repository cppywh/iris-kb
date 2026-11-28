---
id: binary-pwn-kernel-poll-list-off-by-null-arbitrary-free-uaf
title: poll_list 对象利用：do_sys_poll 按 fd 数量分配 kmalloc-32~4k、链表释放被 off-by-null 改 next 后变成任意 kfree/UAF（corCTF 2022 CoRJail）
type: scenario
domain: binary
path: binary/pwn/kernel
technique: poll-list-linked-free-arbitrary-free-uaf
aliases:
- CoRJail
- corCTF 2022 poll_list
- poll_list 任意释放
- do_sys_poll 堆喷
- poll_list next 指针覆盖
- 内核 off-by-null 转 UAF
- CVE-2022-27666 exp7
tags:
- linux-kernel
- pwn
- poll-list
- off-by-null
- arbitrary-free
- uaf
- pipe-buffer
- docker-escape
- heap-grooming
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:31:12+08:00'
  notes: 已对照原文与 11 张图核对：cormon_proc_write 的 count==PAGE_SIZE 时 len=PAGE_SIZE 与 syscalls[len]=0 越界写、do_sys_poll 的栈头 30 项+每页 510 项 kmalloc 链表分配、out_fds 沿 next 逐节点 kfree、图09 exploit 日志的 spray 2048 seq_operations/72 user_key_payload/14 poll_list/off-by-one/arb free/leak proc_single_show 0xffffffff81327e80 与 heap 0xffff8...、图10 pipe_buffer ops 覆盖与 ROP、图11 root shell 均与原文一致；已修正正文一处堆风水描述（原写“下一个 0x20/0x40 位置”，按图2A/2B 与日志改为“紧邻的下一个 kmalloc-4096 满页 poll_list 节点，其 next 指向 kmalloc-32 小节点”）。原文为定制内核模块题，仅链接 v5.10.127 源码，未显式标注受影响版本区间，未设置 affected_versions；CVE-2022-27666 仅为 exp7 思路来源未写入 cve。PoC 未独立执行
---

## 一句话结论

`poll()` 进入内核后由 `do_sys_poll()` 按被监视 fd 数量分配 `poll_list` 结构（`kmalloc-32` 到 `kmalloc-4k`，链式相连），释放时沿 `poll_list->next` 单链表逐节点 `kfree`；当漏洞能在相邻对象末尾写 1 字节 NUL 时，只要清掉某个 `poll_list->next` 的低字节，就能让释放循环 `kfree` 到被篡改指针指向的对象（配合 `target-0x18` 错位释放可精确释放任意结构），把 off-by-null 升级为任意释放/UAF；corCTF 2022 CoRJail 用它释放 `user_key_payload`/`seq_operations` 完成内核基址与堆地址泄露，再用 `pipe_buffer` 劫持 ROP 并借 `switch_task_namespaces`+`fs_struct` 完成 Docker 逃逸。

## 原理

- **poll_list 的内存布局与分配**：`struct poll_list { struct poll_list *next; int len; struct pollfd entries[]; }`。`do_sys_poll()` 先在栈上放 `POLL_STACK_ALLOC=256` 字节的头节点（约 30 个 `pollfd`），剩余 fd 按 `POLLFD_PER_PAGE=510` 个一页分批 `kmalloc(struct_size(walk, entries, len), GFP_KERNEL)`，并通过 `walk->next` 串成单链表。**被监视 fd 总数直接决定分配大小与桶**（30+510+1 个 fd 会得到栈头 + 一个满页节点 + 一个 1 项节点），是可控的堆喷原语。
- **释放路径才是利用点**：`out_fds` 分支执行 `walk = head->next; while (walk) { pos = walk; walk = walk->next; kfree(pos); }`。循环条件与下一次 `kfree` 的地址都来自 `poll_list->next` 的第一个 QWORD；篡改它就能让内核 `kfree` 任意地址，或把链表截断/延长。
- **off-by-null 如何命中 next**：CoRJail 的 `cormon_proc_write` 在 `count == PAGE_SIZE` 时令 `len = PAGE_SIZE`，随后 `syscalls[len] = '\x00'` 在 `kmalloc(PAGE_SIZE)` 对象末尾之外写一个 NUL。堆风水让紧邻的下一个 kmalloc-4096 块是某个满页 `poll_list` 节点（其 `next` 指向 kmalloc-32 小节点），NUL 清掉该 `next` 指针最低字节，使其落到附近另一个可控对象；`pthread_join` 结束 poll 线程触发释放循环，即对错位对象执行 `kfree`。
- **错位释放技巧放大原语**：若直接把 `next` 指向目标对象 X，`kfree(X)` 释放的是 X 起始处；想让 X 本身保留而释放“X 之前若干字节开始的块”，可把 `next` 设为 `X - 0x18`——`kfree` 从该地址取“块头”，从而把 X 所在堆块以不同起点释放，制造与后续分配重叠的 UAF。也可以用“第一个 QWORD 为 0 的对象”让循环在释放一个节点后停止，用于只释放单个对象。
- **为什么要 poll_list 而不是 msg_msg**：CoRJail 的 seccomp 明确禁用 `msgget/msgsnd/msgrcv`（以及 io_uring/nftables 被裁掉、`STATIC_USERMODEHELPER` 禁掉 modprobe_path 技巧），但 `poll`、`add_key/keyctl`、`setxattr`、`/dev/ptmx`、`pipe` 仍可用；poll_list 提供了大小可控、可由用户触发分配/释放、且释放地址受链表指针影响的替代载体。
- **CoRJail 完整利用链**：
  1. `sched_setaffinity` 绑核（slab per-CPU），堆喷 `seq_operations`（打开 `/proc/self/stat`）填充 `kmalloc-32`；
  2. 用 `setxattr` 先把 32 字节堆块清零（LIFO 复用），再 `add_key("user", ...)` 分配首 QWORD 为 NULL 的 `user_key_payload`；
  3. 对 cormon 写 4096 字节触发 off-by-null，等待 poll 线程结束触发链表释放，造成 `user_key_payload` 被越界释放并与后续 `seq_operations` 重叠；
  4. `keyctl_read` 读回重叠后的 `user_key_payload`，`seq_operations` 的函数指针（如 `single_next`）泄露内核基址；
  5. 该重叠同时把 `user_key_payload->datalen` 覆盖成大值，`keyctl_read` 越界读 `tty_file_private`（`open("/dev/ptmx")`）泄露堆地址；
  6. 释放并重排 `seq_operations`/`user_key_payload`，用 0x20 大小的 `poll_list` 占位，再以 `setxattr` 把块首 QWORD 写成 `泄露堆地址 - 0x18`，释放 poll 线程时错位 `kfree` 掉目标附近的 `pipe_buffer` 数组；
  7. 用 600 字节 `user_key_payload` 在重叠位置伪造 `pipe_buffer`，把 `anon_pipe_buf_ops` 指向栈迁移 gadget，`close` 管道触发 ROP；
  8. ROP 执行 `commit_creds(prepare_kernel_cred(0))`，`find_task_by_vpid(1)` + `switch_task_namespaces(init_nsproxy)`，再用 `copy_fs_struct(init_fs)` 生成新 `fs_struct` 并写回当前任务 `current->fs`（seccomp 禁用了 `setns()`，只能在内核里手工完成等价操作），最后经 KPTI trampoline 回用户态拿 shell。
- **保护边界**：题目开启 KASLR/SMEP/SMAP/KPTI、`CONFIG_SLAB_FREELIST_RANDOM/HARDENED`，所以利用不走 freelist 篡改，而是靠“错位 kfree + 对象重叠 + 信息泄露 + pipe_buffer ops 劫持”；这也是该链可复用的原因。

## 触发条件

- 存在能在对象末尾跨页写 1 字节 NUL（或不大于 1 字节越界写）的漏洞，且可让相邻位置落到 poll_list 节点或能被释放循环解引用的对象上。
- 目标内核允许 `poll()` 且 fd 数量可较大（可分配多个 kmalloc 桶的 poll_list 节点）；`add_key/keyctl`、`setxattr`、`/dev/ptmx`、`pipe` 等系统调用/设备可用（CoRJail 中 seccomp 仅禁了 msg* 等）。
- 能绑核并做稳定的 slab 堆风水（同 CPU 的 kmalloc-32/0x20 等缓存），且允许通过重试提高命中率。
- 需要内核符号偏移（`prepare_kernel_cred`、`commit_creds`、`find_task_by_vpid`、`switch_task_namespaces`、`init_nsproxy`、`init_fs`、`copy_fs_struct`、KPTI trampoline）——通过泄露的内核基址加固定偏移计算。
- 容器场景还要求能修改 `task->fs` 完成命名空间/根目录切换（或不依赖 setns 的等价逃逸）；CTF 需可读 flag/宿主文件验证。

## 利用步骤

1. 确认漏洞的越界写位置与相邻堆块可控性，选择 poll_list 作为释放载体：打开漏洞设备，绑定 CPU0。
2. 堆喷：大量打开 `/proc/self/stat` 分配 `seq_operations`（kmalloc-32），用 `setxattr` 清零空闲块后 `add_key` 分配首 QWORD 为 NULL 的 `user_key_payload`，控制堆布局。
3. 创建多个 poll 线程监视大量 fd（用 `poll()` 的 fd 数量控制节点大小与桶），使 poll_list 节点分布在目标对象附近；主线程 `write(fd, buf, PAGE_SIZE)` 触发 off-by-null。
4. `pthread_join` 结束 poll 线程，触发 `do_sys_poll` 的链表释放；检测是否有 `user_key_payload` 被错误释放（`keyctl_read` 读到异常/与 `seq_operations` 重叠）。
5. 分配新的 `seq_operations` 覆盖被释放的 key 对象，`keyctl_read` 泄露内核基址；修好/保留被破坏的 key 用于越界读 `tty_file_private` 泄露堆地址。
6. 释放 `seq_operations` 与 key，创建 0x20 `poll_list` 占位；用 `setxattr` 把首 QWORD 写成 `目标堆地址 - 0x18`，再次结束 poll 线程触发错位 `kfree`，释放目标附近的 `pipe_buffer` 数组。
7. 用可控 `user_key_payload` 重叠 `pipe_buffer`，伪造 `anon_pipe_buf_ops` 为栈迁移 gadget 并布置 ROP（commit_creds / switch_task_namespaces / copy_fs_struct 写 current->fs / KPTI 返回）。
8. `close`/释放管道触发 ROP，回到用户态执行提权/逃逸后的 shell；失败则调整绑核、喷数与错位偏移重试。

## PoC

```c
/* poll_list 布局（目标内核 v5.10 系列） */
struct poll_list {
    struct poll_list *next;
    int len;
    struct pollfd entries[];
};

/* 让 do_sys_poll 分配指定大小的 poll_list 节点：
   fd 总数 = 30（栈头） + 510（满页节点） + N，N 决定最后一个节点大小 */
int nfds = 30 + 510 + 1;
struct pollfd *pfds = calloc(nfds, sizeof(struct pollfd));
for (int i = 0; i < nfds; i++) { pfds[i].fd = fd; pfds[i].events = POLLERR; }
poll(pfds, nfds, 3000);   /* 阻塞期间节点常驻，join/超时后按 next 链释放 */

/* 触发 off-by-null：count 等于 PAGE_SIZE 时 syscalls[PAGE_SIZE] = 0 */
write(vuln_fd, data, 4096);
```

```c
/* 错位释放后伪造 pipe_buffer，把 anon_pipe_buf_ops 指到栈迁移 gadget（地址随内核基址调整） */
*(uint64_t *)&fake[0x10] = target_object + 0x30;   /* anon_pipe_buf_ops */
*(uint64_t *)&fake[0x38] = kernel_base + PIVOT_OFF; /* push rsi; ...; jmp [rsi+0x66] */
*(uint64_t *)&fake[0x66] = kernel_base + POP_RSP_RET;
```

说明：结构复现与关键步骤示意，内核版本、结构偏移、gadget 与符号偏移需按目标内核重新确定；仅用于授权测试，不执行。

## 变体与关联

- 变体：`poll_list` 的分配大小由 fd 数量控制，可在 `kmalloc-32` 到 `kmalloc-4k` 间选择，与 `seq_operations`（32）、`user_key_payload`（可变）、`tty_file_private`、`pipe_buffer` 等对象组合做不同大小档的重叠。
- 变体：释放循环也可用于“只释放一个对象”（让被改写的 `next` 指向首 QWORD 为 0 的对象）或“延长链表”造成重复释放；错位释放的偏移（如 -0x18）按目标对象头部字段调整。
- 变体：若 `add_key` 被禁用，可用 `msg_msg`（CVE-2022-27666 exp7 原路线）、`sk_buff`、`xattr` 等替代占位对象，但释放载体仍需具有“用户可控链表指针 + 自动 kfree”特性。
- 关联：[[binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration]]（seq_operations UAF 泄露/劫持）；[[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]] 与 [[binary-pwn-kernel-cve-2021-22555-msg-msg-oob-double-free-pipe-ops-rop]]（pipe_buffer ops 劫持 ROP）；[[binary-pwn-kernel-file-uaf-fcount-pte-overlap-dmaheap-physical-rw]]（同样用 `switch_task_namespaces`+`copy_fs_struct(init_fs)` 完成命名空间/根目录切换）；[[binary-pwn-kernel-buddy-page-spray-packet-tx-ring]]（页级堆风水）。
- 边界：无 off-by-null/越界写、poll 被 seccomp 禁用、slab 随机化导致布局不稳、缺少可控对象重叠或内核符号泄露时，需换载体或先补泄露；错位释放偏移错误会直接 panic。

## 检测与防御

- **修漏洞**：内核模块对 `count` 做 `len = min(count, PAGE_SIZE - 1)` 并在拷贝后按实际长度写终止符；对越界写做 KASAN/KFENCE 检测。
- **减少可利用面**：seccomp 限制不必要的 `poll`/`add_key`/`setxattr` 组合不是根本手段；关键是不给任意 free/越界写原语。
- **内核加固**：开启 KASLR/SMEP/SMAP/KPTI、`CONFIG_SLAB_FREELIST_RANDOM/HARDENED`、`CONFIG_STATIC_USERMODEHELPER`、`CONFIG_RANDOM_KMALLOC_CACHES`（若可用），并启用 `CONFIG_DEBUG_LIST`/KFENCE 发现链表破坏。
- **检测**：内核日志中出现 `kfree` 非法地址/链表损坏/`BUG: unable to handle page fault`；容器内短时间大量 `poll` 线程、`add_key`/`keyctl`、`setxattr`、`/dev/ptmx`、`pipe` 组合行为；CTF 环境关注异常 `poll` fd 数量与进程绑核。
- **响应**：隔离主机/容器，采集内核日志与内存镜像，检查是否有非预期模块/内核符号访问与提权后的命名空间变更。
