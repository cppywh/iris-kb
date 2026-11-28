---
id: binary-pwn-kernel-d3kheap-refcount-double-free-uaf-msg-msg-skbuff-pipe-rop
title: D3CTF2022 d3kheap：ref_count 误初始化造成双重释放转 UAF，msg_msg/sk_buff 泄露堆与内核基址、pipe_buffer ops 劫持 ROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-refcount-double-free-uaf-msg-msg-skbuff-pipe-buffer-rop
aliases:
- d3kheap
- D3CTF2022 kernel pwn
- ref_count double free
- msg_msg UAF
- sk_buff 堆喷
- pipe_buffer ops 劫持
- MSG_COPY 越界读
- commit_creds ROP
tags:
- kernel-pwn
- linux-kernel
- double-free
- uaf
- msg-msg
- sk-buff
- pipe-buffer
- rop
- commit-creds
- heap-spray
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T16:02:35+08:00'
  notes: 已对照全文与8张图核对：ioctl 0x1234/0xdead、ref_count初值1+add后2、del以ref_count判断且kfree后不置空导致二次释放（图01/02）、SLUB仅查freelist头故用victim占位转UAF、96字节主消息+0x400辅助消息堆喷、MSG_COPY探测victim队列、sk_buff(socketpair write/read)定位与伪造msg_msg、放大m_ts越界读+伪造next任意读、减0x400得UAF对象地址、pipe_buffer泄露anon_pipe_buf_ops、victim_addr+0x100伪造ops->release=PUSH_RSI_POP_RSP_POP_4VAL_RET栈迁移、commit_creds(init_cred)+swapgs_restore+22返回getRootShell，均与原文exp一致；图09实测qid=1038、内核基址0xffffffff86c00000、uid=0(root)与卡片一致。与CVE-2021-22555卡共享同一msg_msg/sk_buff/pipe_buffer模板但入口原语不同（netfilter OOB vs 模块ref_count误初始化），related判定成立；dup-scan未涉及。CTF自定义模块无受影响版本，未设affected_versions正确。未执行exp。
---

## 一句话结论

D3CTF2022 的 d3kheap 内核模块用 `ref_count` 而非 buf 指针判断释放状态，且释放后不置空、初值错误导致同一 1024 字节 buf 可被释放两次；由于 SLUB 的直接 double-free 检查只比对 freelist 首对象，可用「分配→释放→让 victim 结构体占位→再次释放」把 double free 转成 UAF。以 0x400 的辅助 `msg_msg` 为 victim，配合 `sk_buff` 堆喷定位与伪造消息、`pipe_buffer` 泄露内核基址并劫持 `pipe_buf_operations->release` 做栈迁移，最终用 `commit_creds(init_cred)` ROP 提权。

## 原理

- **模块缺陷**：ioctl `0x1234`（add）在 `buf == NULL` 时用 `kmem_cache_alloc_trace(..., 1024)` 分配并 `++ref_count`；`0xdead`（del）在 `buf` 非空且 `ref_count` 非零时 `--ref_count; kfree(buf);`，但 `kfree` 后既不清空 `buf` 也不置无效标记。`ref_count` 初值为 1，add 后变 2，第一次 del 后变 1 但仍可再次进入 del 分支，对同一 buf 再 `kfree` 一次——判断依据是计数器而不是「buf 是否已释放」，形成 double free。
- **绕 SLUB double-free 检查**：SLUB 空闲时会检查待释放对象是否等于 freelist 头（类似 glibc fastbin 的 double-free 检测），连续两次 `kfree` 同一地址会被发现。改造成 UAF：分配 1024 对象 → 第一次 del 释放 → 让另一个内核结构体（victim）占用该 slab → 第二次 del 再释放。此时 victim 仍在使用，但同时在 SLUB freelist 上；由于 SLUB 后进先出，下一次 1024 大小分配拿到的就是 victim。
- **msg_msg 作为 victim**：`struct msg_msg` 由 `list_head m_list`、`m_type`、`m_ts`、`next`、`security` 加消息正文组成；同一队列的消息用 `m_list` 串成双向链表。每个队列先发 96 字节主消息、再发 0x400 字节辅助消息（kmalloc-1k），释放出的模块 buf 大概率被某条辅助消息占用。`MSG_COPY` 允许不摘链读取指定序号消息，便于探测。
- **sk_buff 定位与伪造**：`sk_buff` 的用户数据单独分配，`sk_buff` 只存指针；用 `socketpair` 创建大量 socket 后 write/read 即可成对分配/释放 sk_buff 及其数据区。向 UAF 对象写入任意内容后，被覆盖的辅助消息 `MSG_COPY` 会失败但不崩溃，从而确定命中的消息队列；再以 sk_buff 数据区伪造 `msg_msg` 头（`m_ts` 放大）实现越界读，读出相邻辅助消息的主消息头地址，再伪造 `next` 指向相邻主消息头做任意读，得到相邻辅助消息地址，减 0x400 即 UAF 对象地址。
- **pipe_buffer 泄露与劫持**：创建管道时内核一次分配多个连续的 `pipe_buffer`（`page/offset/len/ops/flags/private`），总大小落在 kmalloc-1k；其中 `ops` 指向内核 text 的 `anon_pipe_buf_ops`，读出即恢复 KASLR 基址。UAF 对象地址已知，可用 sk_buff 在对象上伪造 `pipe_buffer`：`ops` 指向对象内伪造的 `pipe_buf_operations`，把 `release` 写成 `PUSH_RSI_POP_RSP_POP_4VAL_RET` 等栈迁移 gadget，并在同一伪造数据区布置 `commit_creds(init_cred)` + `swapgs_restore_regs_and_return_to_usermode` 的 ROP 链。
- **触发**：关闭管道两端时内核调用 `pipe_buffer->ops->release`，栈迁移到伪造 ROP 链，`commit_creds(init_cred)` 把当前进程 cred 换成 init_cred，再经 KPTI trampoline 返回用户态执行 `getRootShell()`，得到 root shell。

## 触发条件

- 目标内核加载了存在该 ref_count 缺陷的 d3kheap 模块，且未限制非特权用户 open `/dev/d3kheap` 与 ioctl。
- 内核使用 SLUB 分配器，未开启会阻断利用的 KASAN/KFENCE 或强 freelist 校验（CTF 环境一般如此）；目标内核版本与 exp 中的结构偏移、gadget 地址匹配（exp 硬编码了 `0xffffffff81000000` 基址与各 gadget 偏移）。
- 攻击者可在单 CPU 上稳定堆喷（exp 用 `sched_setaffinity` 绑核），并能创建大量 msg queue、socketpair 与 pipe（未受 RLIMIT 限制）。
- 已知或可测 `struct msg_msg`、`pipe_buffer`、`pipe_buf_operations` 布局与目标内核符号/偏移。

## 利用步骤

1. 绑定单核；创建 16 对 socketpair、打开 `/dev/d3kheap`，建立 4096 个消息队列。
2. 模块 add 分配 1024 对象；对每个队列发送 96 字节主消息与 0x400 字节辅助消息，中途 del 释放一次，让某条辅助消息占用该对象。
3. 再次 del 对同一 buf 释放，完成 double free→UAF；向 UAF 对象堆喷 sk_buff 写入垃圾，用 `MSG_COPY` 逐队列探测，读取失败的队列即 victim 队列。
4. 释放 sk_buff 后重新堆喷伪造 `msg_msg`：`m_ts = 0x1000 - sizeof(msg_msg)`，通过 `MSG_COPY` 越界读到相邻辅助消息头（校验 MSG_TAG），得到其主消息地址；再伪造 `next` 指向该主消息头做任意读，取得相邻辅助消息地址，减 0x400 得到 UAF 对象地址。
5. 修复 UAF 对象的 `msg_msg` 头（写两个有效堆地址作为 m_list），从队列真正接收释放该对象；随后创建 256 个管道并写入数据，堆喷 `pipe_buffer` 占位，读出 `pipe_buffer->ops`（`anon_pipe_buf_ops`）并减去已知偏移得到内核基址。
6. 在用户态构造伪造 `pipe_buffer`（`ops = victim_addr + 0x100`）与伪造 `pipe_buf_operations`（`release = push rsi; pop rsp; pop 4regs; ret` gadget + 偏移），在 `fake_secondary_msg[0x20]` 起布置 ROP：`pop rdi; ret` → `init_cred` → `commit_creds` → `swapgs_restore_regs_and_return_to_usermode + 22` → 用户态 `getRootShell` 及 cs/ss/rflags/rsp。
7. 用 sk_buff 把伪造内容堆喷到 UAF 对象；关闭全部管道触发 `release`，栈迁移执行 ROP，返回用户态调用 `getRootShell()` 得到 uid=0。

## PoC

```c
// 双释放触发（简化）
#define OBJ_ADD  0x1234
#define OBJ_DEL  0xdead
add();          // kmem_cache_alloc_trace(..., 1024); ++ref_count
del();          // --ref_count; kfree(buf); buf 未置空
// ... 让 msg_msg 辅助消息占用该 1024 slab ...
del();          // 同一 buf 再次 kfree -> double free -> victim UAF

// 伪造 msg_msg 头（sk_buff 数据区）
struct msg_msg {
    struct list_head m_list;   // next/prev 需为有效堆地址，防 unlink 崩溃
    uint64_t m_type;           // VICTIM_MSG_TYPE
    uint64_t m_ts;             // 放大到 0x1000 - sizeof(struct msg_msg) 做越界读
    uint64_t next;             // 指向相邻主消息头做任意读
    uint64_t security;
};

// pipe_buffer / pipe_buf_operations 伪造
struct pipe_buffer {
    uint64_t page; uint32_t offset, len;
    uint64_t ops;              // = victim_addr + 0x100
    uint32_t flags; uint32_t padding; uint64_t private;
};
struct pipe_buf_operations {
    uint64_t confirm;
    uint64_t release;          // = kernel_offset + PUSH_RSI_POP_RSP_POP_4VAL_RET
    uint64_t try_steal, get;
};
// ROP: pop rdi; ret / init_cred / commit_creds / swapgs_restore_regs_and_return_to_usermode+22
//      / 占位 / 占位 / getRootShell / user_cs / user_rflags / user_sp / user_ss
// 最后 close 所有 pipe fd 触发 ops->release
```

- 实测：exp 运行后成功定位 victim 队列（示例 qid=1038），泄露 `anon_pipe_buf_ops` 与内核基址，关闭管道触发伪造 release 后返回用户态 `getRootShell()`，输出 `uid=0(root) gid=0(root)`。

## 变体与关联

- 关联：[[binary-pwn-kernel-cve-2021-22555-msg-msg-oob-double-free-pipe-ops-rop]] 使用同一套 `msg_msg` 主/辅消息 → `sk_buff` → `pipe_buffer` ops 的利用模板，但入口是 netfilter 空字节 OOB 造成的别名化 double free；本卡是模块 ref_count 错误造成的直接 double free 转 UAF，前半段原语与 PoC 不同。
- 关联：[[binary-pwn-kernel-page-level-uaf-pipe-buffer-off-by-null]]、[[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]] 展示 pipe_buffer 相关 UAF 的其它升级路线。
- 变体：若 SLUB freelist 保护更强，可改用跨 cache 或 data-only 字段改写；若不希望依赖 `pipe_buffer`，可用 `msg_msg` 任意读直接改 cred 或 modprobe_path（受内核配置影响）。
- 边界：CTF 模块漏洞，不是真实内核 CVE；exp 硬编码内核基址、gadget 与结构偏移，换内核版本需重新适配；KASAN/KFENCE/CFI 会阻断；非特权 msg/pipe 受限时喷不出布局。

## 检测与防御

- 检测（内核/主机）：同一内核对象出现双重 `kfree` 或 freelist 异常（SLUB debug/KASAN 报告）；大量同尺寸 msg queue（0x1000/0x400 组合）、socketpair 与 pipe 创建；内核对 `msgrcv(MSG_COPY)` 的高频调用；`pipe_buf_operations` 指向堆而非内核 text 段等异常。
- 防御（模块/代码）：不要用引用计数代替「指针是否已释放」的判断；释放后立即置空 buf 并把 ref_count 归零；用 `kref` 等标准机制；对 ioctl 参数做完整校验。
- 防御（内核加固）：开启 SLAB_FREELIST_HARDENED/RANDOM、KASAN（测试）、CFI；限制非特权用户的消息队列/管道资源（RLIMIT_MSGQUEUE、pipe-max-size）；容器环境用 seccomp 限制 `msgsnd/msgrcv/pipe/socketpair` 滥用。
