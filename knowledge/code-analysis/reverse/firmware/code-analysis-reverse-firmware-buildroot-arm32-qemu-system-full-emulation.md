---
id: code-analysis-reverse-firmware-buildroot-arm32-qemu-system-full-emulation
title: ARM32 路由器固件完整系统仿真：strings 识别 Buildroot 2012.02/内核 2.6.36 后按同版本重编译 versatilepb zImage+dtb+ext2，qemu-system-arm 启动登录页调试
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: buildroot-arm32-qemu-system-full-emulation
aliases:
- Buildroot 重编译固件仿真
- qemu-system-arm versatilepb 固件
- ARM32 路由器完整仿真
- 固件 strings 版本识别
- 华硕 RT-AC5300 仿真
- binwalk trx 解包
tags:
- firmware
- iot
- arm32
- qemu-system
- buildroot
- binwalk
- strings
- emulation
- router
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V744
  verified_at: '2026-11-14T09:33:46+08:00'
  notes: 已对照原文与全部7图核对：图01 binwalk -e trx（TRX 头/LZMA/squashfs 4.0）、图03 strings 1C 得到 Linux 2.6.36.4brcmarm/GCC 4.5.3/Buildroot 2012.02/ARMv7 与 /root/initrd、图04 qemu-arm-static chroot、图06 firmadyne libnvram 的 /etc/cert.pem 报错、图05 menuconfig 选 arm、图07 versatilepb 仿真中的 RT-AC5300 登录页，均与卡片一致；qemu-system-arm -M versatilepb 启动命令与 output/images 产物列表逐字一致。'加载固件 rootfs' 为原文登录页截图所隐含的必要步骤（原文细节外链 gitbook，描述较粗），卡片 confidence medium 合理。无组件版本，未设 affected_versions。与 dual-env 卡（Debian armel qcow2+tap）构建方式不同，dedup_review 判 related 新卡成立；dup-scan.json 无涉及本卡 pair；引用卡均存在。
---

## 一句话结论

对 ARM32 路由器固件（原文样本为华硕 RT-AC5300 的 .trx），先用 `binwalk -e` 解包、用 `strings` 从内核/initrd 识别 Linux 2.6.36.4brcmarm、GCC 4.5.3、Buildroot 2012.02 与 ARMv7，再下载同版本 Buildroot、`make menuconfig` 按目标重编译出 `zImage`、`versatile-pb.dtb`、`rootfs.ext2`，用 `qemu-system-arm -M versatilepb` 完整启动文件系统，即可直接与路由器登录页交互并用 Burp 测 Web 漏洞，无需购买真实设备。

## 原理

- **binwalk 提取**：固件镜像（如 .trx）内嵌 SquashFS/内核等多个段，binwalk 按签名识别并 `-e` 提取；原文样本为小端序 ARM，签名提示 3X ARM 版本，最终得到完整 www 文件系统（`squashfs-root`），可静态检查或交给源码分析器找入口。
- **strings 识别版本信息**：对提取出的内核/initrd 文件（原文为 `1C`）执行 `cat 1C | strings | grep "version"`，得到 `Linux version 2.6.36.4brcmarm (yau@yau.chang) (gcc version 4.5.3 (Buildroot 2012.02))`、`ARMv7 SMP PREEMPT`；再 grep `/etc/`、`/root/` 确认 initrd 路径（`/root/initrd`）。这组信息决定后续仿真环境的内核与根文件系统版本。
- **用户态仿真（快速验证单程序）**：把 `qemu-arm-static` 拷入 `squashfs-root`，`sudo chroot . ./qemu-arm-static /bin/sh` 进入固件根文件系统，直接运行 `httpd`；常见 NVRAM 相关错误可用 firmadyne 的 `libnvram.so` 通过 `LD_PRELOAD` 伪造，另需在 `/etc/cert.pem` 生成证书。该方法适合只启动单个程序，不能完整还原整个路由器软件栈。
- **完整系统仿真（重建内核与 rootfs）**：Buildroot 是交叉编译嵌入式 Linux 系统（内核 + 根文件系统）的工具；选择与固件一致的 2012.02 版本，`make menuconfig` 选目标（versatilepb/ARM），编译后产出 `zImage`、`versatile-pb.dtb`、`rootfs.ext2`、`rootfs.squashfs`、`rootfs.tar` 与 `start-qemu.sh`。用 `qemu-system-arm -M versatilepb -kernel zImage -dtb versatile-pb.dtb -drive file=rootfs.ext2,if=scsi,format=raw -append "rootwait root=/dev/sda console=ttyAMA0,115200"` 启动完整 Linux，加载固件 rootfs 后即可与登录页交互。
- **为什么需要完整仿真**：`httpd` 会连带启动路由器的大量软件与依赖（NVRAM、网络接口、init 脚本），user-mode 共享宿主内核无法满足；system-mode 提供完整内核/网络/进程环境，便于运行时交互和调试。
- **加密固件**：近年固件常加密；原文建议分析旧版本固件了解加密流程，或从真实设备获取解压后的固件，再套用上述提取/仿真流程。

## 触发条件

- 目标为 ARM32（原文为小端 ARMv7）路由器固件，已获得固件镜像（官方仓库下载，或按更新请求的 User-Agent 拦截获取）。
- 宿主机具备 binwalk、qemu-system-arm、Buildroot 编译工具链与 root 权限；有与固件匹配的 Buildroot 版本与目标配置。
- 仅用于授权测试；仿真环境的网络应与生产网络隔离，避免把仿真设备暴露到公网。

## 利用步骤

1. 获取固件：从官方仓库下载；若拿不到，分析升级流程并模拟合法更新请求（如自定义 User-Agent）拦截下载。
2. `binwalk -e <firmware.trx>` 提取文件系统，浏览 `squashfs-root` 中的 www 目录与二进制。
3. 识别环境：对内核/initrd 文件执行 `cat <file> | strings | grep "version"`，记录内核版本、GCC、Buildroot 版本、ARM 架构；必要时用 `strings` 查 `/etc/`、`/root/` 路径。
4. 快速验证：`cp /usr/bin/qemu-arm-static squashfs-root/`，`sudo chroot . ./qemu-arm-static /bin/sh` 后运行 `httpd`；NVRAM 报错时 `export LD_PRELOAD="/firmadyne/libnvram.so"`，并准备 `/etc/cert.pem`。
5. 完整仿真：下载对应 Buildroot 版本，`make menuconfig` 选择目标与组件，编译内核与 rootfs；在 `output/images` 得到 zImage、dtb、rootfs.ext2。
6. 启动：`qemu-system-arm -M versatilepb -kernel zImage -dtb versatile-pb.dtb -drive file=rootfs.ext2,if=scsi,format=raw -append "rootwait root=/dev/sda console=ttyAMA0,115200"`，等待登录页可访问。
7. 用 Burp Suite 代理访问仿真路由器 Web 界面，测试固件内组件/服务引入的 Web 漏洞；运行时观察异常行为。

## PoC

```bash
# 1) 提取固件
binwalk -e RT-AC5300.trx
# 2) 识别内核/构建环境
cat 1C | strings | grep "version"
# Linux version 2.6.36.4brcmarm (yau@yau.chang) (gcc version 4.5.3 (Buildroot 2012.02) ) #1 SMP PREEMPT
# 2.6.36.4brcmarm SMP preempt mod_unload modversions ARMv7

# 3) 用户态仿真
cp /usr/bin/qemu-arm-static squashfs-root/
cd squashfs-root/
sudo chroot . ./qemu-arm-static /bin/sh
export LD_PRELOAD="/firmadyne/libnvram.so"
httpd

# 4) 完整系统仿真
qemu-system-arm -M versatilepb -kernel zImage -dtb versatile-pb.dtb \
  -drive file=rootfs.ext2,if=scsi,format=raw \
  -append "rootwait root=/dev/sda console=ttyAMA0,115200"
```

原文给出 Buildroot 编译产物（rootfs.ext2/squashfs/tar、start-qemu.sh、versatile-pb.dtb、zImage）与上述启动命令，并展示了登录页在 QEMU 中可访问。

## 变体与关联

- 关联卡片：[[code-analysis-reverse-firmware-arm32-qemu-user-and-system-dual-env-boa-hosts]]（qemu-arm-static chroot + Debian armel versatilepb 虚拟机的双环境，与本卡的 Buildroot 自编译内核路线互补）。
- 关联卡片：[[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]]（MIPS goahead 的 binwalk + qemu-mipsel chroot + libnvram 仿真）。
- 关联卡片：[[code-analysis-reverse-firmware-qemu-system-mipsel-router-httpd]]（MIPS 路由器系统级仿真）。
- 变体：加密固件先解密/旧版本分析，再走同一套提取与仿真流程。

## 检测与防御

- 该卡是分析侧环境构建技术；防守方视角：固件应加密并做签名校验，避免暴露调试接口与明文构建信息（strings 即可读出内核/Buildroot 版本）；Web 管理面做最小暴露与强认证，降低被仿真复现后直接利用的风险。
