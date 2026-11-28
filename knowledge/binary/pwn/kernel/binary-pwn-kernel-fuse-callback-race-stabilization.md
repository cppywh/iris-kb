---
id: binary-pwn-kernel-fuse-callback-race-stabilization
title: FUSE 用户态回调稳定内核竞态：mmap FUSE 页制造可控缺页阻塞，读写回调内用管道与漏洞线程握手
type: scenario
domain: binary
path: binary/pwn/kernel
technique: fuse-page-fault-callback-race-stabilization
aliases:
- FUSE 稳定 race
- FUSE 竞态
- FUSE 缺页阻塞
- FUSE 替代 userfaultfd
- evil_read 管道同步
- 内核竞态窗口控制
tags:
- kernel
- pwn
- fuse
- race
- page-fault
- userfaultfd-alternative
- synchronization
- heap-exploit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:20:36+08:00'
  notes: 已对照原文核对：FUSE 请求经 VFS→fuse 内核模块→用户态 fuse_operations 回调（步骤1/2/3）、MAP_SHARED|MAP_FIXED 映射 FUSE 页使 copy_from_user 缺页阻塞、evil_read 准备页内 payload 并 read(pipe) 等待、arb_write 溢出改 next 后 write(pipe) 放行的双向握手，均与原文代码和图 01/08 一致；CVE-2022-0185 应用描述准确；medium/high 合理。未验证点：未实际复现；CTF bzImage 中 FUSE 需 root 的边界原文已说明，真实环境可用性需目标 userns/FUSE 配置。
---

## 一句话结论

把 FUSE 文件 mmap 进攻击进程的地址空间后，内核对这块页的任何访问（`copy_from_user`/缺页）都会被 FUSE 内核模块转交给挂载进程的用户态 `read` 回调；回调里可以任意阻塞（如读管道等待另一个线程），从而把「内核在某个精确点暂停」变成可控的用户态同步原语——在 `unprivileged_userfaultfd=0` 或 userfaultfd 不可用的环境里替代 userfaultfd 稳定内核竞态；CVE-2022-0185 用它把 `msg_msg` next 覆盖与 `modprobe_path` 写入排成确定性时序。

## 原理

- **FUSE 请求路径**：挂载 FUSE 文件系统后，对该目录/文件的 open/read/write/getattr 等操作先经 VFS 进入 `fuse` 内核模块（步骤 1），内核模块把请求放入队列并唤醒用户态守护进程；守护进程按注册的 `fuse_operations` 回调处理（步骤 2），结果再经 VFS 返回系统调用（步骤 3）。回调运行在攻击者自己进程的用户态线程中，完全可控。
- **缺页即阻塞点**：把 FUSE 文件以 `MAP_SHARED|MAP_FIXED` 映射到指定地址；当内核代码（如 `copy_from_user`）访问该页触发缺页时，会向 FUSE 发读请求并等待用户态回调返回数据。回调不返回，内核线程就一直停在这次内存访问处——等价于 userfaultfd 的 `UFFDIO_COPY` 阻塞效果。
- **为什么比普通堆风水稳定**：竞态利用最怕「另一线程在错误时刻改堆」。FUSE 回调提供的是双向握手：漏洞线程先完成前置布置（如把 `msg_msg->next` 覆盖为目标地址），再通过管道/信号放行回调；回调返回的页内容才被内核拷入目标位置。这样把「同一时间窗内两个操作」变成「先 A 后 B 的确定顺序」。
- **数据注入**：回调返回的页内容由攻击者完全控制，可在页内任意偏移布置 payload；内核按原语义把该页内容拷到已被重定向的地址，实现受控写。
- **CVE-2022-0185 中的应用**：mmap 两页 `0x1337000`（匿名）与 `0x1338000`（FUSE），把 `msg_msg` 起点放在 `0x1338000-8` 使 `send_msg` 的 `copy_from_user` 命中 FUSE 页；`evil_read` 填充含 `modprobe_win` 的页后阻塞在 `read(fuse_pipes[0])`；另一线程 `arb_write` 触发 `fsconfig` 溢出把 `msg_msg->next` 改为 `modprobe_path-8`，然后 `write(fuse_pipes[1], "A", 1)` 放行；FUSE 回调返回，内核完成拷贝，数据落到 `modprobe_path`。
- **适用范围**：CTF 的 bzImage 内核通常只允许 root 调用 FUSE（无法在普通用户提权链中使用）；真实环境可通过 unprivileged user namespace + FUSE 挂载获得该原语，或用 `fusermount`/直接 mount。若目标禁用 unprivileged userns/FUSE，则退回 userfaultfd 或其它窗口放大手段。

## 触发条件

- 攻击者可挂载 FUSE 文件系统（真实环境通常经 unprivileged user namespace；老内核/特定配置也可直接 mount）。
- 目标内核存在需要「在特定缺页/拷贝点暂停」的竞态或堆布局利用（如 double fetch、free-realloc 窗口、msg_msg next 覆盖）。
- 能创建管道/线程，用 libfuse 注册 `read`（或 write/getattr）回调。
- 目标 mmap 地址可选择且页对齐（`MAP_FIXED` 固定到预定布局）。

## 利用步骤

1. 编写 FUSE 程序：注册 `evil_read` 回调，在回调内准备 payload 页并对管道执行阻塞 `read`；`fuse_main` 挂载到某目录。
2. 在漏洞利用进程中 `open("evil/evil")` 并把其内容 `mmap(0x1338000, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, evil_fd, 0)`，与前一页匿名映射相邻。
3. 把需要内核读取/拷贝的对象（如 `msg_msg`）布置在 FUSE 页起始处，使内核路径触发对 FUSE 页的缺页。
4. 启动漏洞线程：先在可控时机完成堆溢出/指针覆盖，再写管道放行 FUSE 回调。
5. FUSE 回调返回攻击者构造的页内容，内核沿用原路径把数据写入被重定向的目标（如 `modprobe_path`）。
6. 触发后续动作（如 `call_modprobe`）验证提权；必要时用多组页/多次握手重试。

## PoC

FUSE 回调与同步骨架（按原文 CVE-2022-0185 用法）：

```c
int evil_read(const char *path, char *buf, size_t size, off_t offset,
              struct fuse_file_info *fi) {
    char evil_buffer[0x1000];
    memset(evil_buffer, 0x43, sizeof(evil_buffer));
    memcpy(evil_buffer + 0x1000 - 0x30, modprobe_win, sizeof(modprobe_win));
    size_t len = 0x1000;
    if (offset >= len) return size;
    if (offset + size > len) size = len - offset;
    memcpy(buf, evil_buffer + offset, size);
    read(fuse_pipes[0], &signal, 1);   // 阻塞，等待漏洞线程完成覆盖
    return size;
}

// 漏洞线程
void *arb_write(void *args) {
    // ... fsconfig 溢出把 msg_msg->next 覆盖为 modprobe_path - 8 ...
    write(fuse_pipes[1], "A", 1);      // 放行 FUSE 回调
}
```

```text
mmap(0x1337000, 0x1000, ..., MAP_ANONYMOUS|MAP_FIXED)
mmap(0x1338000, 0x1000, ..., MAP_SHARED|MAP_FIXED, evil_fd)  // FUSE 页
send_msg(target, (msg *)(0x1338000 - 8), 0x1010 - 0x30, 0)   // 命中缺页
```

## 变体与关联

- **变体**：FUSE 回调可挂在 `write`、`getattr`、`open` 等操作上，按触发路径选择阻塞点；也可让回调返回错误制造不同分支。
- **变体**：userfaultfd 可用时优先 userfaultfd（接口更直接）；FUSE 适用于 `unprivileged_userfaultfd=0`、userns 受限但 FUSE 可用的真实环境。
- **关联**：[[binary-pwn-kernel-cve-2022-0185-fsconfig-legacy-param-underflow-msg-msg-modprobe]]（该技术的主要示例与完整提权链）、[[binary-pwn-kernel-double-fetch-user-pointer-race-flag]]（userfaultfd/FUSE 放大 double fetch 窗口）、[[binary-pwn-kernel-ioctl-maxbuffer-stack-read-leak-rop-commit-creds]] 等需要稳定时序的内核利用。
- **边界**：bzImage/CTF 内核中 FUSE 通常仅 root 可用，普通用户 shell 无法挂载；目标禁用 FUSE 或 userns、或 mmap 地址被占用时不可用；FUSE 回调线程阻塞会影响同进程其它 FUSE 操作，需要独立 fd/线程规划。

## 检测与防御

- **防御**：限制 unprivileged user namespace 与 FUSE 挂载（`sysctl kernel.unprivileged_userns_clone=0`、`user.max_user_namespaces=0`、禁止 `fusermount` setuid）；对容器/沙箱禁用 FUSE 设备。
- **加固**：开启 `CONFIG_FUSE_FS` 最小化暴露；内核缓解（KASLR/SMEP/SMAP/HARDENED_USERCOPY）不能直接阻止该同步原语，但会提高后续利用门槛。
- **检测**：非特权进程挂载 FUSE、mmap 固定地址与异常页布局；进程内 FUSE 回调线程长期阻塞并伴随大量堆喷射/`msg_msg` 操作；同一进程同时出现 `/dev/fuse` 与漏洞触发系统调用（如 `fsconfig`）。
