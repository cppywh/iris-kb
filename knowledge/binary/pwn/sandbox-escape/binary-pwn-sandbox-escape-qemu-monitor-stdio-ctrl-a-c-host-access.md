---
id: binary-pwn-sandbox-escape-qemu-monitor-stdio-ctrl-a-c-host-access
title: QEMU 未显式关闭 monitor：guest 内 Ctrl-A C 切入 stdio monitor，绕过内核提权直接操作宿主侧拿 flag
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-monitor-stdio-ctrl-a-c-escape
aliases:
- QEMU monitor 逃逸
- -monitor null 缺失
- Ctrl-A C monitor
- QEMU monitor stdio
- 启动脚本漏洞
- kernel pwn 非预期解
tags:
- qemu
- monitor
- sandbox-escape
- virtualization
- ctf
- misconfiguration
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:06:55+08:00'
  notes: 已对照原文核对：题目启动脚本无 -monitor null，guest 终端 Ctrl-A C 进入 QEMU monitor 直接拿 flag 的事实；-nographic 下串口与 monitor 复用 stdio 为 QEMU 官方行为，pmemsave/migrate exec 属通用宿主侧利用面。未验证点：原文未记录 monitor 内具体命令与 QEMU 版本，具体可用命令需按目标环境验证；medium 合理。
---

## 一句话结论

QEMU 以 `-nographic`（或串口接 stdio）启动且没有显式写 `-monitor null` 时，monitor 会复用 stdio 并暴露给 guest 用户：在 guest 终端按 `Ctrl-A` 再按 `C` 即切入 QEMU monitor，获得宿主进程侧的管理能力（导出内存、执行宿主命令等），CTF 中无需内核提权即可直接拿 flag；防御/出题侧应始终加 `-monitor null`。

## 原理

- **monitor 是宿主侧管理接口**：QEMU monitor（HMP）提供 `info`、`xp`/`pmemsave`/`memsave`、`migrate`、`sendkey` 等命令，运行在宿主 QEMU 进程上下文中，属于 guest 与宿主之间的信任边界之外。guest 用户本不应能访问它。
- **-nographic 的默认复用**：使用 `-nographic` 时 QEMU 把客户机串口和 monitor 都接到当前 stdio；若启动命令没有 `-monitor null`（或 `-serial mon:stdio` 之外的隔离配置），monitor 就处于可切换状态。
- **切换键**：QEMU 的 stdio 逃逸前缀是 `Ctrl-A`，按 `Ctrl-A` 再按 `C` 在串口控制台与 monitor 之间切换（`Ctrl-A H` 显示帮助）。只要 guest 里能操作终端（无需 root），就能进入 monitor。
- **为什么能直接拿 flag**：进入 monitor 后可用宿主侧能力读取/导出客户机内存（`pmemsave`/`memsave`/`xp`）搜索 flag，或在允许的情况下用 `migrate "exec:<命令>"` 一类接口让宿主执行命令；具体可用命令取决于 QEMU 版本和编译选项，但 monitor 本身已构成完整的 guest→宿主越权，不必再打内核漏洞。
- **与 QEMU 其它逃逸的区别**：semihosting、网卡/PCI 设备越界等需要 guest 内核代码配合或漏洞；本场景纯粹是启动参数配置错误，检测成本极低。
- **可信度说明**：原文只演示了按 `Ctrl-A C` 进入 monitor 后直接取得 flag，未给出具体 monitor 命令；本卡记录该配置弱点与通用利用面，实际命令需按目标 QEMU 版本验证。

## 触发条件

- QEMU 以 `-nographic` 或 `-serial mon:stdio` 启动，且未设置 `-monitor null`（monitor 暴露在 stdio）。
- 攻击者能向 guest 串口终端输入（CTF 中即题目给的 shell）。
- monitor 未被 `-monitor unix:...`/telnet 等隔离到不可达通道。

## 利用步骤

1. 审计启动脚本：检查是否同时存在 `-nographic` 且没有 `-monitor null`（或 monitor 指向其它可访问端点）。
2. 在 guest 终端按 `Ctrl-A`，再按 `C`，进入 QEMU monitor（提示符 `(qemu)`）。
3. 用 monitor 的宿主侧能力取数据：如 `pmemsave <addr> <size> <file>` 导出客户机物理内存搜索 flag、`xp` 查看内存，或在允许的版本上用 `migrate "exec:<命令>"` 等在宿主侧执行命令。
4. 若 monitor 被修复（`-monitor null`），则回到内核漏洞利用路线。

## PoC

```text
# guest 终端内：
Ctrl-A C
(qemu) info status
(qemu) help
# 原文仅演示到进入 monitor 后直接取得 flag，未记录具体命令
```

## 变体与关联

- **变体**：monitor 暴露在 TCP/Unix socket 且无认证时，可从网络/本地直接连接（`nc host port`）而不需 guest 内操作。
- **变体**：`-serial mon:stdio` 与 `-nographic` 相同风险；`-qmp` 端点无鉴权同理。
- **关联**：[[binary-pwn-sandbox-escape-qemu-semihosting-svc-host-command]]（guest 内核经 semihosting 调宿主命令）、[[binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer]]、[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]（真正的 QEMU 设备漏洞逃逸）、[[binary-pwn-kernel-qemu-initramfs-gdb-workflow]]（正常调试配置）。

## 检测与防御

- **防御**：启动 QEMU 时显式加 `-monitor null`（或 `-monitor unix:/path,server,nowait` 并做权限控制），不要把 monitor 暴露给不可信终端；QMP 同样要鉴权/隔离。
- **加固**：CTF 出题模板中把 monitor 关闭作为固定检查项；生产/沙箱环境禁用 `migrate exec` 等宿主执行类能力，QEMU 以最小权限运行。
- **检测**：审计 QEMU 启动参数（`-nographic` 且无 `-monitor null`）；监控 `Ctrl-A` 逃逸序列后出现的 monitor 命令；异常的内存导出文件与宿主进程派生。
