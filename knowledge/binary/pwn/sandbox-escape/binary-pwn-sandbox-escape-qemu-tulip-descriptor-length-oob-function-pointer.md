---
id: binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer
title: QEMU tulip 网卡描述符长度未校验（CVE-2020-11102）：rx/tx_frame 越界读写改 len 字段，覆盖设备结构函数指针逃逸到宿主
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-tulip-descriptor-length-oob-function-pointer-escape
aliases:
- CVE-2020-11102
- QEMU tulip 逃逸
- tx_frame rx_frame 越界
- 描述符长度未校验
- MemoryRegion 函数指针
- Escape from the Earth
tags:
- qemu
- tulip
- nic
- oob
- sandbox-escape
- function-pointer
- pci
- cve
cve:
- CVE-2020-11102
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:27:51+08:00'
  notes: 已对照原文 Escape from the Earth 与完整 exp 核对：CVE-2020-11102、patch 8ffb7265、TULIPState 的 rx_frame/tx_frame[2048] 与 len 字段、oob_read(0xFFFFD560/0xFFFFDEC8)、system=leak-0xbad820、oob_write(0xFFFFCCB0/0xFFFFF800) 后 readl(pmem) 触发均与原文一致；已修正卡内原文未出现的 dprintf/offset 0xC 描述，改为 MemoryRegion/PCIDevice 函数指针与 readl 触发；原文未显式标注受影响版本区间，未设置 affected_versions。PoC 未独立执行
---

## 一句话结论

QEMU 的 tulip 网卡模拟对 guest 传入的描述符长度不做校验（CVE-2020-11102），`tx_frame`/`rx_frame` 两个 2048 字节数组可被越界写覆盖紧随其后的 `tx_frame_len`/`rx_frame_len` 字段，把长度改成受控大值后即获得从数组基址出发的越界读写；用它在宿主 qemu 进程内泄露 libc、改写设备结构里的函数指针（如日志 handler）与参数槽，再触发 MMIO 调用即可在宿主机执行命令。

## 原理

- **设备模型在宿主用户态**：tulip 是 QEMU 模拟的 PCI 网卡，guest 通过 MMIO/PIO 与描述符环交互，设备代码在宿主 qemu 进程上下文执行。任何设备结构越界读写都直接影响宿主进程内存。
- **漏洞位置**：`TULIPState` 结构包含 `uint8_t rx_frame[2048]; uint8_t tx_frame[2048]; int tx_frame_len; int rx_frame_len; ...`。收/发路径按 guest 描述符中的 length 拷贝数据，未校验长度不超过 2048（官方修复 commit 8ffb7265 增加了长度校验），越界字节覆盖相邻的 len 字段乃至更多结构字段。
- **从越界写到任意读写**：先用一次超长收/发覆盖 `tx_frame_len`/`rx_frame_len` 为一个大值；后续描述符以 `frame + offset` 和该 len 作为拷贝范围，就能相对 `TULIPState` 任意偏移读写宿主的设备结构（原文 exp 用固定偏移 `0xFFFFD560`、`0xFFFFDEC8`、`0xFFFFCCB0`、`0xFFFFF800` 等定位字段）。
- **泄露与劫持**：越界读设备结构内的指针（函数指针/堆指针）减固定偏移得到宿主 libc/堆基址；把命令字符串写进设备结构内可控缓冲区，改写 MemoryRegion/PCIDevice 结构中的函数指针为 `system` 并把参数槽指向命令；触发设备寄存器访问（exp 中最终 `readl(pmem)`），即在宿主执行 `cat flag` 等命令。
- **逃逸本质**：guest（甚至只需 guest root 能映射 PCI BAR/resource0）把恶意长度交给模拟设备，模拟设备的数组越界改写了宿主函数指针——不需要 guest 内核漏洞，也不受 guest KASLR 影响；宿主 ASLR 由越界读泄露解决。

## 触发条件

- QEMU 使用 tulip 网卡设备（如 `-device tulip`），且版本含 CVE-2020-11102（未打 8ffb7265 修复）。
- guest 内可访问该 PCI 设备的 BAR/IO 资源（root 或可用驱动），能构造收/发描述符并触发收发。
- 设备结构中存在可被越界读到的指针（函数指针/堆指针）与可写的 handler/参数槽（原文挑战对 tulip 源码做了适配以稳定利用）。
- 攻击者能在宿主机上执行命令的目标（flag 文件、反弹 shell）。

## 利用步骤

1. guest 内 `ioremap` 目标 PCI BAR（示例 `0xfebf1000`），准备 tx/rx 描述符缓冲与 DMA 内存。
2. 构造超长描述符触发 `tx_frame`/`rx_frame` 越界写，覆盖 `tx_frame_len`/`rx_frame_len` 为所需长度，建立越界读写窗口。
3. 越界读设备结构中的函数指针（如日志 handler）与堆指针，计算宿主 libc/堆基址。
4. 把命令字符串写入设备结构内可控缓冲区；伪造调用参数结构（handler、参数槽、状态字段）并越界写到目标偏移。
5. 触发设备寄存器访问/收发（exp 中最终 `readl(pmem)`），使被覆盖的函数指针以命令为参数执行。
6. 验证宿主命令执行/读取 flag；必要时恢复被改结构避免 qemu 崩溃。

## PoC

```c
/* 关键步骤示意：通过超长收/发建立越界窗口，再读写设备结构 */
char *leak = oob_read(0xFFFFD560, 8);          /* 读 TULIPState 内指针 */
uint64_t system = *(uint64_t *)oob_read(0xFFFFDEC8, 8) - 0xbad820;
char *cmd = "cat /etc/passwd";
oob_write(0xFFFFCCB0, strlen(cmd), cmd);       /* 写命令串 */
/* 伪造 0x60 字节结构：handler=system、参数槽指向 cmd、status 等 */
oob_write(0xFFFFF800, 0x60, fake_struct);
readl(pmem);                                   /* 触发 handler 调用 */
```

说明：结构复现与偏移示意，QEMU 版本/设备布局/gadget 偏移按目标调整；仅用于授权测试，不执行。

## 变体与关联

- 变体：其他 QEMU 网卡/存储设备同样存在“guest 提供的长度未校验 → 设备结构越界”模式；重点看描述符 length、scatter-gather 计数与 DMA 边界。
- 变体：越界读写可直接改 `MemoryRegionOps`/`PCIDevice` 等结构中的函数指针，也可改参数槽构造 `system`/`popen` 调用；不同 QEMU 版本字段偏移需重算。
- 变体：若无法泄露，可改用 partial pointer overwrite 或固定基址（关闭 ASLR 的 CTF）直接劫持。
- 关联：[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]（自定义 PCI 设备 MMIO 越界改函数指针，同一逃逸目标但不同设备/漏洞）；[[binary-pwn-sandbox-escape-qemu-semihosting-svc-host-command]]（QEMU 暴露的另一种宿主执行面）；[[binary-pwn-sandbox-escape-bhyve-e82545-udp-tso-checksum-oob-stack-rop]]（另一虚拟化组件越界逃逸）。
- 边界：打过 CVE-2020-11102 补丁、guest 无 BAR 访问权限、设备未启用或使用 virtio 时失效；exp 偏移强依赖目标 QEMU 构建。

## 检测与防御

- **升级**：应用 QEMU 官方修复（校验描述符长度不超过 frame 大小）；跟进其他设备模型的安全补丁。
- **最小暴露**：不使用不必要的设备模型；对 guest 使用最小权限（非 root 不能直接映射 BAR），限制 qemu 进程的文件与网络权限。
- **检测**：qemu 进程崩溃/越界访问告警（ASAN/KASAN 构建）、guest 对 NIC BAR 的异常描述符长度、qemu 派生 shell 或访问 flag 文件的行为。
- **加固**：以低权限用户/容器运行 qemu，启用 seccomp/AppArmor，敏感文件不放在 qemu 可达路径。
