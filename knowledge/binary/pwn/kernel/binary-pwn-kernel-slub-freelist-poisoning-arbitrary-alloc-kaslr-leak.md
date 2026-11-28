---
id: binary-pwn-kernel-slub-freelist-poisoning-arbitrary-alloc-kaslr-leak
title: SLUB freelist 投毒实现任意地址分配：UAF 改 next 指针 + 双次 alloc 拿到目标地址对象，猜 page_offset_base 读 secondary_startup_64 泄内核基址
type: scenario
domain: binary
path: binary/pwn/kernel
technique: slub-freelist-poisoning-arbitrary-address-alloc-kaslr-leak
aliases:
- SLUB freelist poisoning
- freelist 任意地址分配
- UAF next 指针投毒
- kmem_cache 任意分配
- page_offset_base 猜解
- secondary_startup_64 泄露内核基址
- RANDOM_FREELIST 利用
tags:
- kernel
- pwn
- slub
- freelist
- uaf
- arbitrary-alloc
- kaslr
- heap-leak
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:06:49+08:00'
  notes: 已对照原文核对：UAF 后读 free 对象头 8 字节得明文 next、page_offset_base 掩码猜测、目标 page_offset_base+0x9d000-0x10 双次 alloc、data.ptr[2]-0x30 得内核基址、失败保留 fd 重试均与 exp 一致。未验证点：未实际复现，具体内核镜像偏移需按目标 bzImage 确认。
---

## 一句话结论

内核对象 UAF 且能读写已释放块时，若目标内核只开了 `CONFIG_SLAB_FREELIST_RANDOM` 而未开 `CONFIG_SLAB_FREELIST_HARDENED`，free 对象的头 8 字节就是明文 freelist next 指针；把它改写为「目标地址 - 0x10」，连续两次分配即可让第二次返回目标地址上的对象，从此对该对象读写等于任意内核地址读写；再从 free 对象泄出的堆指针猜 `page_offset_base`，读取 `page_offset_base + 0x9d000` 处的 `secondary_startup_64` 指针即可算出内核基址、绕过 KASLR。

## 原理

- **free 对象的头 8 字节是 freelist next**：SLUB 把空闲对象串成单链表，指针存放在对象起始处。未开启 `CONFIG_SLAB_FREELIST_HARDENED` 时该指针不做编码，读一个刚 free 的 UAF 块即可看到指向堆上另一个 free 对象的地址（原文观察到不同次泄露的页内偏移不同）。
- **RANDOM_FREELIST 只打乱初始顺序**：`CONFIG_SLAB_FREELIST_RANDOM` 在 slab 页创建时随机打乱对象在初始 freelist 中的顺序，但运行期的分配/释放仍遵循 LIFO——释放的对象插回表头，下一次分配取表头。因此 UAF 改写表头对象的 next 就会直接决定后续分配返回值。
- **两次分配拿到目标地址**：设 UAF 对象为 F、当前 freelist 表头也是 F。把 `F->next` 改为 `T - 0x10` 后：
  1. 第一次 `alloc` 返回 F，freelist 表头变为 `T - 0x10`；
  2. 第二次 `alloc` 返回 `T - 0x10`，并把表头更新为 `*(T - 0x10)` 的值。
  此后对该对象 `read/write`，落在 `T - 0x10` 起的 192 字节窗口，其中 `T` 位于对象偏移 0x10。
- **避免 alloc 崩溃的关键**：第二次分配会把 `*(T - 0x10)` 当作下一个 free 对象指针。若该值为非法的内核地址，下一次分配解引用就会 panic。原文把目标选在 `page_offset_base + 0x9d000`，其前 0x10 字节恰好为 0，使新表头为 NULL，SLUB 转而向 buddy 申请新的 slab，避免崩溃。经验：目标地址往前挑一段有 8 字节 0 的区域。
- **泄露内核基址**：刚 free 的对象头 8 字节给出一个内核堆地址，用 `addr & 0xfffffffff0000000` 掩码猜出内核直接映射区基址 `page_offset_base`（该内核固定 0x9d000 偏移处存放 `secondary_startup_64` 的地址）。把目标定为 `page_offset_base + 0x9d000`，分配后读对象偏移 0x10 得到该函数指针，减去其在内核镜像内的固定偏移（原文取值 -0x30）即得内核基址；失败就重试。
- **失败重试的注意点**：猜错 `page_offset_base` 时不要退出进程再重启，否则退出时 slub 的 double free 检查会命中；保留原 fd 直接重新走利用流程。
- **为什么能跨过 SMEP/SMAP/KPTI**：本阶段只做数据读写，不执行用户态代码；拿到任意读写后，攻击者可选择改 cred、改函数表等数据攻击，或转入 ROP。
- **依赖**：目标内核未开 `CONFIG_SLAB_FREELIST_HARDENED`（否则 next 被 cookie/地址异或编码，需先泄 cookie 解密）；UAF 对象所在的 cache 可读写且内容可控。

## 触发条件

- 存在 UAF：`free` 后全局指针/句柄未置空，仍可 `read`/`write` 已释放对象。
- 内核未开启 `CONFIG_SLAB_FREELIST_HARDENED`；开启 `CONFIG_SLAB_FREELIST_RANDOM` 不影响（只打乱初始顺序）。
- 能通过 UAF 读泄堆地址；`page_offset_base` 附近目标地址前有 8 字节 0（如 `page_offset_base + 0x9d000 - 0x10`）。
- 目标内核镜像中 `secondary_startup_64` 相对基址偏移已知（可本地用同版本 bzImage 确定）。

## 利用步骤

1. 打开设备，`alloc` 一个对象并 `close`/`free` 触发 UAF（同时保持另一个 fd 可对同一对象 read/write）。
2. `get` 读回 free 对象的头 8 字节，得到堆地址 `heap_leak`；`page_offset_base = heap_leak & 0xfffffffff0000000`。
3. 计算目标 `T = page_offset_base + 0x9d000`；把 `heap_leak` 对象（表头）的 next 改写为 `T - 0x10`。
4. 连续两次 `alloc`：第二次返回 `T - 0x10` 处的对象。
5. `get` 读该对象偏移 0x10（即 `T`）处的值，得到 `secondary_startup_64` 地址；减去固定偏移得到内核基址与 KASLR 偏移。若读到的值明显非法则重试（保留 fd）。
6. 之后把目标改为任意内核地址（如 `n_tty_ops` 的 read 槽、`cred`、`modprobe_path` 等）重复步骤 3-4，即获得该地址的读写。

## PoC

最小化时序（对应原题 `xkmod` ioctl 0x1111111/0x6666666/0x7777777 与 192 字节 cache）：

```c
alloc(fd0);                      // 分配对象
edit(fd0, data);                 // 初始化内容
close(fd0);                      // free 但全局 buf 悬空 -> UAF

get(fd1, &data);                 // 读 free 对象，头 8 字节为 freelist next
size_t heap_leak = data.ptr[0];
size_t page_offset_base = heap_leak & 0xfffffffff0000000;

data.ptr[0] = page_offset_base + 0x9d000 - 0x10;  // 投毒 next
data.offset = 0; data.length = 8;
edit(fd1, &data);
alloc(fd1); alloc(fd1);          // 第二次分配落在目标地址

data.length = 0x50;
get(fd1, &data);                 // 读对象偏移 0x10 处的 secondary_startup_64
size_t kernel_base = data.ptr[2] - 0x30;  // 按目标镜像固定偏移修正
size_t kernel_offset = kernel_base - 0xffffffff81000000;
```

## 变体与关联

- **变体**：开启 `CONFIG_SLAB_FREELIST_HARDENED` 时 next 被 `ptr ^ random ^ swab(addr)` 编码，需要先泄 cookie 或改用其他对象（如 `msg_msg`、`pipe_buffer`）做任意读写。
- **变体**：拿到任意读写后不劫持代码流，直接扫描/覆写 `cred`（`task_struct->cred` 或按 `comm` 搜索）做 data-only 提权。
- **关联**：[[binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration]]（UAF/泄露 + pt_regs ROP 的同类前半段）、[[binary-pwn-kernel-kmem-cache-uaf-encoded-callback-hijack]]（同 cache UAF 复用）、[[binary-pwn-kernel-task-struct-comm-scan-init-cred-lpe]]（任意读写后的 cred 扫描）、[[binary-pwn-kernel-ret2dir-physmap-spray-rop-commit-creds]]（physmap 相关技巧）。
- **边界**：`page_offset_base` 猜解依赖内核直接映射区的固定布局；开启 `CONFIG_RANDOMIZE_MEMORY` 时只有 9 位随机，仍需掩码猜解 + 重试。目标地址前必须有 8 字节 0，否则下一次分配可能崩溃。

## 检测与防御

- **防御**：修复 UAF（free 后置空、引用计数、RCU 延迟释放）；开启 `CONFIG_SLAB_FREELIST_HARDENED`、`init_on_free=1`、`CONFIG_HARDENED_USERCOPY`。
- **加固**：开启 `CONFIG_RANDOMIZE_MEMORY`、KASLR、KPTI；限制普通用户访问存在 UAF 的字符设备。
- **检测**：free 对象的 freelist next 被改写为非 heap 地址；短时间内重复 open/close 同一设备并在 free 后 read/write；内核日志出现 slab freelist 错误、double free 或 GPF；`secondary_startup_64` 附近内存被异常读取。
