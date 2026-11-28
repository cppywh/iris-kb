---
id: iot-hardware-canon-dryos-firmware-flash-dump-ncfw-deobfuscate
title: 佳能打印机 DryOS 固件获取与分析：SPI Flash 夹取转储、官方更新包提取 NCFW/NCA 与反混淆加载
type: scenario
domain: iot
path: iot/hardware
technique: canon-dryos-firmware-extraction-ncfw-deobfuscate
aliases:
- 佳能打印机固件提取
- NCFW 解包
- NCFW 反混淆
- CEFW/NCA 包格式
- W25Q16JV 转储
- CH341A flashrom 夹取
- DryOS 固件分析
- DryShell UART
tags:
- iot
- printer
- canon
- dryos
- firmware
- spi-flash
- w25q16jv
- ch341a
- flashrom
- ncfw
- nca
- deobfuscation
- uart
- dryshell
- ida
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: 'Canon ImageCLASS MF644Cdw 固件 10.02 / DryOS 2.3 release #0059'
verification:
  verified_by: verifier-V720
  verified_at: '2026-11-14T03:08:15+08:00'
  notes: '已对照原文与13张截图核对：W25Q16JV引脚、bootloader 0x10000000/eMMC 0x1500000→0x40B00000、NCFW提取dd命令、包格式、反混淆公式、DryShell vers/xd/xm 均吻合；图06放大确认DRYOS 2.3 release #0059；图片缺05与正文空占位属实；未实际执行提取/反混淆'
---

## 一句话结论

佳能 ImageCLASS 打印机的固件可以两条路拿到：硬件上对主板 W25Q16JV（16Mbit SPI NOR）用 SOP8 夹 + CH341A + flashrom 转储，但转储到的只是加载地址 0x10000000 的引导加载程序，真正固件在 eMMC 的 0x1500000、映射到 0x40B00000；软件上直接从纯 HTTP 的固件更新流量取下载地址，或从官方 Windows 更新工具（自解压 PE）中用 `grep --byte-offset 'NCFW'` 定位并 `dd` 切出 CEFW/NCFW 包。NCFW 内容用逐字节 `tmp=(data[i]-(offset+i)-1); data[i]=~((2*tmp)|(tmp>>7))` 反混淆后得到若干 NCA 块（含写入 eMMC 的地址、日期、版本），再用针对该格式的 IDA loader 按加载地址分析，配合 UART 上暴露的 DryShell（`vers`、`xd`/`xm`）即可开展漏洞研究。

## 原理

- **硬件路径**：主板上有标注 UART、eMMC、Flash、CPU 的丝印/芯片；W25Q16JV 是 8 引脚 SOIC SPI NOR，按数据手册引脚（/CS、DO、/WP、GND、DI、CLK、/HOLD、VCC）用 SOP8 夹即可在线读取，CH341A + flashrom 导出整片内容。Flash 里是引导加载程序（binwalk 可见 zlib 数据、证书、源码路径字符串如 `dryos/src/mohacs_boot/...`），不含文件系统/ELF/PE。
- **加载地址**：在 IDA 中按绝对地址引用推断 bootloader 加载基址为 0x10000000；bootloader 从 eMMC 偏移 0x1500000 读 0x40 字节 BOOTABLE HEADER 到 0x40B00000，校验 magic/checksum 后启动，因此主固件镜像的映射地址是 0x40B00000。
- **软件路径**：打印机管理面板的固件更新走纯文本 HTTP，设置代理即可看到固件下载 URL；官方更新工具（如 `win-mf643-641-fw-v1005.exe`）是自解压档案，7z 解出内层 PE（`mf643c_mf642c_mf641c_v1005_typea_w.exe`），NCFW 包以原始数据附加在 PE 尾部，`grep --byte-offset --only-matching --text 'NCFW'` 得到偏移后用 `dd` 切分。
- **包格式（原文图）**：
  - CEFW：`HDR SIZE | UNZIPPED SIZE | PKG SIZE` + gzip 数据；仅从互联网在线升级时存在，解压后含一个或多个 NCFW。
  - NCFW：`NCFW | PKG SIZE | HDR SIZE | DATA SIZE` + 混淆数据 + 签名，可含多个 NCFW 块（每块自带头、数据与签名）。
  - NCA：`NCA | ADDRESS | DATE | VERSION | PKG SIZE | DATA SIZE` + NCA BLOCK 0 + 后续 NCA HEADER/BLOCK；ADDRESS 是写入 eMMC 的目标地址，DATE 直接十六进制（如 0x20220222），VERSION 为版本。
  - SIG/MM：首个 NCA 常见 SIG 包（保存各 NCA 的加密签名）与 MM 包（`MM MAGIC | HDR SIZE | ADDRESS | more MM headers`，记录其余 NCA 的 eMMC 地址）。
- **反混淆**：NCFW 的 data 逐字节变换：`tmp = (uint8)(data[i] - (offset + i) - 1); data[i] = ~((2 * tmp) | (tmp >> 7))`；offset 为包内偏移参数。逆变换/正向变换都可用该式在本地复现，解出 NCA。
- **调试面**：bootloader 与 DryOS 通过 UART 输出日志（如 `DRYOS version 2.3, release #0059`、`BOOTLOADER ... CHECK OK`），找到 TX/RX/GND 焊盘接 USB 串口即可进入 DryShell；`vers` 查看各模块版本，`xd`/`xm` 读写内存，`!hd` 一类自定义命令可转储分配器 freelist，对后续漏洞利用很有帮助。
- **边界**：不同型号的 Flash/eMMC 布局、NCFW 偏移与混淆 offset 不同；官方更新工具版本变化会改变包位置；在线升级可能只提供 CEFW，需要先解 gzip；硬件夹取需要断电/在线读取兼容性处理。

## 触发条件

- 有目标打印机实物或官方固件更新程序（Windows PE/macOS DMG）。
- 硬件路径：能接触主板，具备 SOP8 夹、CH341A 编程器与 flashrom；软件路径：能设置代理观察管理面板更新请求，或能下载官方更新工具。
- 需要 IDA/Ghidra 与针对 Canon NCFW 的加载/解包脚本；UART 路径需要焊接/杜邦线接串口并知道波特率。
- 仅用于授权设备研究/CTF/漏洞挖掘。

## 利用步骤

1. 硬件转储：断电夹取 W25Q16JV，`flashrom -p ch341a_spi -r flash.bin`；`binwalk flash.bin` 确认引导加载程序与字符串。
2. 软件提取：7z 解开官方更新 exe，`grep --byte-offset --only-matching --text 'NCFW' <inner.exe>` 得到各包偏移，按包边界 `dd` 切出 package1/2/3.bin（固件、语言包、DCON）。
3. 解包：按 NCFW 头取 data size/offset，套用反混淆函数还原数据；按 NCA 头解析出 eMMC 地址、大小、日期、版本与各块。
4. IDA 加载：用该格式的 loader（Synacktiv 已开源 canon-mf644 loader）按 0x10000000（bootloader）与 0x40B00000（主固件）加载，先跑自动函数发现，再按日志字符串（`logf(..., "[PREFIX] %s ...", "func_name")`）给函数命名。
5. 找 UART 焊盘接串口，抓 bootloader/DryOS 日志，进入 DryShell 用 `vers`、`xd`、`xm` 验证固件版本与内存布局。
6. 对网络服务做端口/协议测绘（HTTP/HTTPS、LPD、IPP、Jetdirect、MFNP、CADM、NetBIOS、SNMP、SLP、WSD、Zeroconf），定位具体任务的入口函数，转入漏洞审计或利用。

## PoC

```bash
# 1) SPI Flash 转储（W25Q16JV，SOP8 夹 + CH341A）
flashrom -p ch341a_spi -r flash.bin
binwalk flash.bin

# 2) 从官方更新工具提取固件包
7z x win-mf643-641-fw-v1005.exe
grep --byte-offset --only-matching --text 'NCFW' mf643c_mf642c_mf641c_v1005_typea_w.exe
# 470016:NCFW  140927837:NCFW  152682373:NCFW
dd if=mf643c_mf642c_mf641c_v1005_typea_w.exe of=package1.bin bs=1 skip=470016 count=$((140927837-470016))
dd if=mf643c_mf642c_mf641c_v1005_typea_w.exe of=package2.bin bs=1 skip=140927837 count=$((152682373-140927837))
dd if=mf643c_mf642c_mf641c_v1005_typea_w.exe of=package3.bin bs=1 skip=152682373
```

```c
/* NCFW 反混淆（原文例程） */
void NCFW_deobfuscate(unsigned char *data, unsigned int size, char offset) {
    for (unsigned int i = 0; i < size; ++i) {
        unsigned int tmp = (unsigned char)(data[i] - (offset + i) - 1);
        data[i] = (unsigned char)~((2 * tmp) | (tmp >> 7));
    }
}
```

```text
# DryShell（UART）
Dry> vers
DRYOS version 2.3, release #0059
Dry> xd <addr>      # 内存转储
Dry> xm <addr> l <addr> <value> f   # 内存修改/填充
Dry> !hd            # 自定义：转储分配器 freelist（原文利用时添加）
```

原文完整利用（CADM 堆溢出）的 shellcode 也依赖这里的固件分析与 UART 调试路径。

## 变体与关联

- **其他获取方式**：eMMC 直接读取/芯片离线读取、固件更新包中间人抓取、厂商支持网站下载；纯 HTTP 更新还允许直接拿到下载 URL。
- **其他 Canon 机型**：NCFW/NCA 格式与 DryOS 也用于其他 imageCLASS 机型与佳能相机，型号间 header 字段与 eMMC 地址不同。
- **关联**：[[iot-hardware-stm32-firmware-extraction-uart-flash-swd-rdp]]（通用 MCU 固件提取思路）、[[iot-protocol-canon-dryos-netbios-name-parser-heap-overflow-function-pointer-rce]] 与 [[iot-protocol-canon-dryos-cadm-checkpassword-heap-overflow-fake-chunk-shellcode]]（基于本固件分析发现的 DryOS 漏洞）。
- **边界**：硬件夹取受在线电路影响可能读失败；NCFW 的混淆 offset 与包偏移随版本变化；在线升级 CEFW 的 gzip 解压后才是 NCFW。

## 检测与防御

- 厂商侧：固件更新使用 HTTPS 与签名校验，禁用/锁定 UART 调试口与 DryShell，启用安全启动校验 bootloader/固件，发布固件时避免在 PE 中明文附加可提取的 NCFW。
- 设备运营方：打印机网络与办公网分段，限制管理面板/更新端点的出网与访问来源，监控异常的固件下载与更新请求。
- 研究/防御检测：监控 UART 暴露、固件提取工具链特征；对打印机固件做完整性校验与版本基线，发现未知固件/调试口启用及时处置。
