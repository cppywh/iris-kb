---
id: iot-hardware-titan-m-uart-console-suzyq-solder-pin
title: Titan M UART 控制台接入：fastboot oem citadel suzyq on + SuzyQable，或焊接主板 RX/TX 引脚获得芯片崩溃后仍存活的调试 shell
type: scenario
domain: iot
path: iot/hardware
technique: titan-m-uart-console-suzyqable-fastboot-oem-citadel-solder-uart-pin
aliases:
- Titan M UART 控制台
- SuzyQable 调试 Titan M
- fastboot oem citadel suzyq on
- ChromeOS EC CCD 调试线
- Titan M 串口 shell
- 焊接 UART 引脚
tags:
- hardware
- uart
- titan-m
- suzyqable
- chromeos-ec
- fastboot
- soldering
- debug-console
- pixel
- android
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V751
  verified_at: '2026-11-14T12:03:09+08:00'
  notes: 已对照原文与 01.png 截图核对：fastboot oem citadel suzyq on + SuzyQable 取得 tty/adb、芯片崩溃或控制台重启后通道关闭、焊接主板 RX/TX 两引脚获得常驻控制台、控制台可看版本/统计/调试日志；图中 RX/TX 焊盘标注与原文一致，原文未给波特率等电气参数。未实际接线验证。
---

## 一句话结论

Titan M（Pixel 安全芯片，基于 ChromeOS EC）暴露 UART 调试控制台：在 fastboot 模式执行 `fastboot oem citadel suzyq on` 并用 SuzyQable 连接，即可在笔记本上得到 tty 控制台；但芯片崩溃或重启后该通道会关闭。焊两根线到主板 UART 的 RX/TX 引脚可获得崩溃后仍存活的常驻控制台，是固件漏洞利用开发中验证执行流跳转的实用观测手段。

## 原理

- Titan M 与 ChromeOS 嵌入式控制器（EC）同源，保留了 UART console；控制台可查看版本、统计数据，并输出调试日志。
- SuzyQable 本是官方用于调试 Chrome OS microcontroller 的 CCD 线缆，对 Titan M 同样适用；该通道需要在 fastboot 模式用厂商命令激活。
- 主板上 Titan M 附近有 UART 测试点（照片中标注 RX、TX 两个焊盘），焊接引线接 USB-UART 转接器即可；这种方式与芯片运行状态解耦，芯片崩溃或经控制台重启后控制台不会断开。

## 触发条件

- 拥有目标 Pixel 设备并获准做硬件/固件研究；焊接方式需要拆机并接受设备风险。
- SuzyQ 方式需要设备能进入 fastboot 模式并执行 `fastboot oem citadel suzyq on`。

## 利用步骤

1. SuzyQ 方式：设备启动到 fastboot 模式，执行 `fastboot oem citadel suzyq on`；用 SuzyQable 连接手机与笔记本，系统出现对应 tty，作为串口控制台接入。同一线缆同时提供 adb 通道。
2. 焊接方式：拆机后在主板上定位 Titan M 芯片旁的 UART RX/TX 测试点（文中有照片标注），焊接两根线接 UART 转接器；上电即可获得控制台。
3. 在漏洞利用开发中用控制台观察调试日志：例如跳转到会打印内容的函数，验证执行流已被劫持（可利用 >556 字节 Keymaster 请求覆盖返回地址的场景）。
4. 选择接入方式：SuzyQ 在芯片崩溃或经控制台重启后通道关闭，需要重新进 fastboot 激活，不适合频繁崩溃的调试；焊接方式全程在线，适合利用开发。

## PoC

```text
fastboot oem citadel suzyq on     # fastboot 模式下激活 SuzyQ 调试通道
# SuzyQable 连接后笔记本上出现对应 tty，直接作为 UART 控制台使用；adb 同时可用
```

```text
# 焊接方式（概念）
主板 Titan M 旁 UART 测试点 RX/TX -> USB-UART 转接器 -> 笔记本串口终端
# 芯片崩溃/重启后控制台仍保持
```

## 变体与关联

- 变体：同源 ChromeOS EC 设备也可用 SuzyQable/CCD 调试；不同板型的 UART 测试点位置不同。
- 关联：[[binary-pwn-rop-titan-m-keymaster-importkey-digest-offset-oob-request-pointer-rop]]（用该控制台验证利用链）、[[iot-hardware-tapo-tc60-uart-uboot-init-sh-root-shell-sd-dump]]（UART 焊盘定位与 U-Boot 交互的同类做法）、[[iot-hardware-saleae-logic-uart-decode]]（用逻辑分析仪解码 UART）。

## 检测与防御

- 检测：生产设备上出现可交互的调试控制台、fastboot 下异常的 OEM 调试命令、物理拆机/焊接痕迹。
- 防御：出厂限制或移除 `oem citadel` 类调试命令；量产板去除 UART 测试点或加保护；对物理访问做防拆检测。
- 说明：原文未给出 UART 波特率等电气参数，焊盘位置以具体板型为准；两种方式均有实操描述与照片，confidence high。
