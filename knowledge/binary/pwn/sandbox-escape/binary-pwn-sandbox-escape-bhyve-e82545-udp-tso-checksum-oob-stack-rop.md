---
id: binary-pwn-sandbox-escape-bhyve-e82545-udp-tso-checksum-oob-stack-rop
title: bhyve E82545 网卡模拟器 TSO/UDP 校验和偏移越界写：guest 触发宿主栈溢出经 ROP 栈迁移实现虚拟机逃逸（FreeBSD-SA-22:05.bhyve）
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: bhyve-e82545-udp-tso-checksum-oob-stack-rop
aliases:
- bhyve 虚拟机逃逸
- FreeBSD-SA-22:05.bhyve
- e82545_transmit OOB
- E1000 网卡模拟器漏洞
- TSO UDP ck_off 越界
- VM escape
- FreeBSD hypervisor escape
tags:
- freebsd
- bhyve
- hypervisor
- vm-escape
- e82545
- e1000
- nic-emulator
- tso
- oob-write
- stack-overflow
- rop
- capsicum
- sandbox-escape
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V721
  verified_at: '2026-11-14T03:04:26+08:00'
  notes: 已对照原文全文与4张图核对：TSO UDP 分支漏检 ckinfo[1].ck_off、alloca 栈缓冲区越界读写、hdr 指针低位改写、tcpdump 泄露栈指针、220字节大分配预置 ROP、4 次相对写 POP RBP/LEAVE 栈迁移、xcalc/system、Capsicum 拦截 execve 均与原文一致。已修正卡内三处与原文不符的表述：保存的 RIP/RBP 无法从 hdr 缓冲区直接触达（原文明确）、IP 头二次写入为受控偏移处受控 DWORD（非 2 字节写原语）、第5步 ~write_off 是包内校验和种子而非 ck_off；标题改为 guest 触发宿主栈溢出。affected_versions 已清空：原文仅给测试环境 FreeBSD 13.0-RELEASE 与修复通告名，未给受影响区间。dedup 仅命中卡自身，dup-scan.json 无相关 pair。未验证点：PoC 依赖具体版本偏移，未在本机复跑；原文未给 CVE 编号。
---

## 一句话结论

FreeBSD bhyve 的 E82545（Intel E1000）网卡模拟器在 `e82545_transmit()` 的 TSO 路径里，对 UDP 包只校验了 `ckinfo[1].ck_start + 8`，漏掉 TCP 分支才有的 `ckinfo[1].ck_off + 2` 检查；guest 可以在上下文描述符里把 1 字节的 `ck_off` 设到 `__builtin_alloca(hdrlen+vlen)` 分配的头缓冲区之外，造成相对栈的 2 字节越界读（读伪首部校验和）与 2 字节越界写（写计算出的 UDP 校验和）。配合 IP 头长度/ID 的受控写入、`hdr` 指针低位改写和 FreeBSD 13.0 默认关闭的 ASLR，可先泄露栈地址，再用 4 次相对 OOB 写构造 `POP RBP`/`LEAVE` 小链把栈迁移到原始 `hdr` 缓冲区中的 ROP 链（`POP RDI; system("/usr/local/bin/xcalc")`），从 guest 逃逸到宿主 bhyve 进程执行命令；启用 Capsicum 的构建会拦截 `execve`，原文未找到绕过。

## 原理

- **设备模型在宿主进程内**：bhyve 在宿主用户态模拟 E1000 网卡，guest 通过 MMIO/IO 端口编程 TX 描述符环；`e82545_transmit()` 遍历描述符、拼 `iovec` 并交给 `e82545_transmit_backend()` 发送，guest 控制的数据结构会直接影响宿主栈。
- **描述符类型**：`E1000_TXD_TYP_C` 是上下文描述符（含 IP/TCP 校验和偏移 `ckinfo[]`、TSO 的 `hdr_len`/`mss` 等），`E1000_TXD_TYP_D` 是数据描述符（保存缓冲区物理地址），`E1000_TXD_TYP_L` 是传统数据描述符；HEAD/TAIL 指针围成环形缓冲区。
- **漏洞点**：TSO 路径从上下文描述符取 `hdrlen` 并检查不超过 240 字节，也检查了 VLAN/IP 字段与 TCP 的 `ckinfo[1].ck_off`；但在非 TCP（UDP）分支只检查 `hdrlen < ckinfo[1].ck_start + 8`，**没有检查 `ckinfo[1].ck_off`**。随后的 `hdr = __builtin_alloca(hdrlen + vlen)` 在栈上分配头缓冲区，而 `*(uint16_t *)&hdr[ckinfo[1].ck_off]` 既被用来读伪首部校验和（OOB 读），又被用来写回计算出的 UDP 校验和（OOB 写）。
- **偏移限制**：`ck_off` 字段只有 1 字节，最多把写指针推到 `hdr` 后约 255 字节；原文栈布局中保存的 RIP/RBP 位于 `iovb`/`tiov` 等大块局部变量之上、距 `hdr` 缓冲区过远，无法从缓冲区直接触达，但改写栈上保存的 `hdr` 指针低 2 字节即可让后续写入间接落到栈内其它位置。
- **IP 头二次写入**：分段循环里 `E1000_TXD_CMD_IP` 分支还会写 `hdr[ckinfo[0].ck_start+2]`（长度）与 `hdr[ckinfo[0].ck_start+4]`（`ipid+seg`），`ck_start`、`hdrlen`、`mss`、`ipid` 同样来自 guest 上下文；原文称其在**受控偏移量处写入受控 DWORD**，与上面的 2 字节校验和写组合成完整的栈写原语，用来拼 gadget 地址。
- **为什么能逃逸**：`e82545_transmit()` 由 `e82545_tx_thread` 调用，栈帧很小，直接覆盖返回地址的窗口有限；但可以改写栈上保存的 `hdr` 指针低 2 字节，让后续分段循环的写操作落到目标位置，并在多次分配/发送中把 ROP 链布置到最初的大 `hdr` 缓冲区，最后用 `POP RBP; LEAVE` 把 RSP 迁移过去。
- **信息泄露**：把 `hdr` 指针低位改到相邻栈区域后，UDP 包会把栈内容发给后端；宿主开启 `gateway_enable="YES"` 时数据包会被转发，guest 侧 `tcpdump` 即可看到带栈指针的报文。FreeBSD 13.0-RELEASE#0 默认未启用 ASLR，因此不需要泄露 bhyve 进程的代码/库基址，只需栈地址。
- **Capsicum 边界**：bhyve 常用 Capsicum 沙盒限制系统调用；启用后即使拿到 ROP，`execve` 等被过滤，原文未找到绕过方式，因此漏洞只在 `WITHOUT_CAPSICUM` 构建或未启用沙盒时能达到命令执行。

## 触发条件

- 宿主运行 FreeBSD 13.0-RELEASE（或含该缺陷的 bhyve 版本），guest 配置了 `e1000` 网卡（原文 `network0_type="e1000"`）。
- guest 内拥有 root 或可编程 PCI 设备寄存器的权限，能配置 TX 描述符环并发起 TSO（`tso` 使能、上下文描述符带 UDP 校验和偏移）。
- bhyve 未启用 Capsicum 沙盒（否则即使拿到 ROP，`execve` 等系统调用也被过滤，无法执行命令）。
- 泄露步骤需要宿主开启 IP 转发（`gateway_enable="YES"`）以便抓到溢出内容；代码执行依赖 FreeBSD 13.0 默认 ASLR 关闭（或已单独泄露栈地址）。

## 利用步骤

1. 在 guest 里定位 E1000 设备并映射寄存器；用 `in*/out*` 原语配置 TX 描述符环：分配对齐的 `tx_ring` 与每描述符数据缓冲区，把缓冲区物理地址写进 `tx_ring[i].dd.buffer_addr`。
2. 由于 FreeBSD 用户态没有 pagemap，编写小内核模块（`pmap_extract(&td->td_proc->p_vmspace->vm_pmap, vaddr)` + `copyout`）把虚拟地址转成物理地址，用于填写描述符和 TDBAL/TDBAH/TDLEN/TDH 寄存器；先 `e1000_tx_disable()`，写寄存器后再 `e1000_tx_enable()`。
3. 构造 TSO UDP 包：上下文描述符设置 `hdr_len`（≤240）、`mss`、`ckinfo[0]`（IP 校验和偏移）、`ckinfo[1]`（UDP 校验和偏移，`ck_valid=1`），数据描述符放攻击者可控的 IP/UDP 报文；把 `ck_off` 设到 `hdr` 缓冲区之外触发越界读写。
4. 泄露：通过多次发送调整 `hdr` 指针低 2 字节，使 UDP 包携带相邻栈内容；宿主开启转发后在 guest `tcpdump` 观察栈指针（原文报文中出现 `...bfde ff7f` 一类地址）。
5. 构造写原语：按原文参数设置 `hdroff = 0x90`（UDP 校验和偏移 `ck_off` 指向保存的 `hdr` 指针槽）、把包内校验和字段置为 `~write_off`，用 OOB 校验和写改写 `hdr` 指针低 2 字节；再借分段循环的 IP 头更新（`mss`/`paylen` 控制分段次数，长度/ID 字段按 gadget 半字配置）在受控偏移处写入受控 DWORD，4 次相对写即可在栈上写出 `POP RBP`/`LEAVE` 小链。
6. 先发送一个 `hdrlen` 较大的包（原文 220 字节，接近 240 上限）占据栈上 `hdr` 缓冲区，并在其中预置 ROP 链：`POP RDI`、指向 `/usr/local/bin/xcalc` 的地址、`system` 地址；随后用较小 `hdrlen` 的分配复用栈空间，触发 `LEAVE` 把 RSP 迁移到该缓冲区执行 `system`。
7. 验证：在宿主 bhyve 进程上下文弹出/启动计算器（原文用 `/usr/local/bin/xcalc`）；若启用 Capsicum 则 `execve` 被拒，需另找绕过。

## PoC

NIC 初始化与触发骨架（原文片段）：

```c
tx_size = tx_nb * sizeof(union e1000_tx_udesc);
tx_ring = aligned_alloc(PAGE_SIZE, tx_size);
memset(tx_ring, 0, tx_size);
for (int i = 0; i < tx_nb; i++) {
    buffer = aligned_alloc(PAGE_SIZE, BUFF_SIZE);
    memcpy(buffer, packet, sizeof(packet));
    tx_buffer[i] = buffer;
    tx_ring[i].dd.buffer_addr = gva_to_gpa(buffer);   // 自定义内核模块 pt.ko 转物理地址
}

e1000_tx_disable();
addr = gva_to_gpa(tx_ring);
e1000_write_reg(TDBAL, (uint32_t)addr);
e1000_write_reg(TDBAH, addr >> 32);
e1000_write_reg(TDLEN, tx_size);
e1000_write_reg(TDH, 0);
e1000_tx_enable();
```

越界写与 ROP 构造（原文关键参数，地址为 FreeBSD 13.0 环境值）：

```c
/* corrupt saved rip */
hdrlen = 32;
hdroff = 0x90;
ipcss  = 12;
tucss  = 0;
mss    = htons(POP_RBP & 0xffff) - hdrlen + ipcss;  // WHAT_LOW
paylen = 2 * mss;
pktlen = paylen + hdrlen;

tx_cd.upper_setup.tcp_fields.tucss = tucss;
tx_cd.upper_setup.tcp_fields.tucse = tucss + 1;
tx_cd.cmd_and_length = paylen | E1000_TXD_TYP_C | E1000_TXD_CMD_IP;
tx_cd.tcp_seg_setup.fields.status  = 0;
tx_cd.tcp_seg_setup.fields.hdr_len = hdrlen;
tx_cd.tcp_seg_setup.fields.mss     = mss;

write_off = SAVED_RIP_OFF - ipcss - 2;
*(uint16_t *)(tx_buffer[head + 1] + tucss)          = ~write_off;             // WHERE
*(uint16_t *)(tx_buffer[head + 1] + ipcss + 4)      = MAKE_WORD(POP_RBP, 1);  // WHAT_HIGH

e1000_tx_transmit(tx_ring, &head, &tx_cd, pktlen);
```

原文完整利用流程为：大 `hdrlen` 包预置 ROP 链 → 4 次相对 OOB 写栈上小链 → `LEAVE` 迁移 RSP 到 `hdr` 缓冲区 → `system("/usr/local/bin/xcalc")`。PoC 依赖具体版本的 gadget 偏移与栈布局，需按目标环境重新测量，未在本机复跑。

## 变体与关联

- 同类原语：E1000 模拟器在其他虚拟化软件中也有校验和/TSO 偏移类 OOB；Reno Robert 2019 年报告的 bhyve 类似问题（CVE-2019-5609）补丁不完整，本漏洞是其绕过。
- 关联：[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]（QEMU 设备 MMIO OOB 改函数指针逃逸，另一种设备模拟器路径）、[[binary-pwn-sandbox-escape-kvm-block-device-mount-host-escape]]（KVM 块设备透传逃逸）。
- 环境变体：宿主 ASLR 开启时需要先泄露 PIE/libc 基址；Capsicum 开启时命令执行被阻断，只能尝试纯数据攻击或沙盒绕过。

## 检测与防御

- 防御：升级到包含 FreeBSD-SA-22:05.bhyve 修复的版本；bhyve 默认启用 Capsicum 沙盒；限制 guest 对 e1000 设备的管理权限；不要给不可信 guest 透传设备或放宽宿主转发配置。
- 检测：guest 侧异常 TSO 描述符（`ck_off` 超出 `hdr_len`、`hdr_len` 接近 240、UDP 校验和偏移与包长不一致）；宿主 bhyve 进程异常崩溃/栈损坏、异常 `system`/`execve` 调用；网络侧出现带栈地址特征的畸形 UDP。
- 注意：该漏洞利用面向宿主内核/用户态进程，测试必须在隔离的实验虚拟机中进行，避免影响生产宿主。
