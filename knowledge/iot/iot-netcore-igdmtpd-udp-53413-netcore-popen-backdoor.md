---
id: iot-netcore-igdmtpd-udp-53413-netcore-popen-backdoor
title: NetCore/磊科路由器 igdmtpd 53413/UDP 后门：硬编码用户名 netcore 认证 + popen 执行任意命令
type: scenario
domain: iot
path: iot
technique: router-udp-53413-netcore-popen-backdoor
aliases:
- 磊科路由器后门
- igdmtpd 后门
- netcore 用户名后门
- 53413 UDP 后门
- NetCore 全系列路由器后门
- 路由器 UDP 命令执行后门
tags:
- iot
- router
- backdoor
- udp
- netcore
- igdmtpd
- command-execution
- hardcoded-credentials
- embedded
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V848
  verified_at: '2026-11-16T06:40:23+08:00'
  notes: '已对照原文与全部21图核对：图20 mptlogin 仅 !strcmp(a1,"netcore") 即 Login succeeded 并 return 0（失败分支 if(*a1) 打印 Login incorrect 后输出 Login: 并 return 53413），图21 命令处理 popen(va2,"r")→read(0x5D3)→sendto 回显，与卡一致。核对中修正：回显字符串由误写的 Login successful 改为原文的 Login succeeded，并补齐失败分支 if(*a1) 与两条 snprintf。dedup复核：与 TP-Link httpDebug、WayOS、iptime d.cgi 等厂商后门为related非同链；dup-scan无pair。原文仅称全系列、未给版本区间，未填affected_versions；原文未给完整UDP报文格式与实测，故confidence low，卡内已注明。未验证点：未还原协议未实测。'
---

## 一句话结论

磊科（NetCore）路由器固件中的 `igdmtpd` 监听 53413/UDP，反编译可见认证函数 `mptlogin` 只比较用户名是否为硬编码的 `netcore`，匹配即返回登录成功；同服务的命令处理函数把传入参数直接交给 `popen(command, "r")` 执行并将输出 `sendto` 回客户端——构成无需真实口令的 UDP 命令执行后门，攻击者向 53413 端口发送 `netcore` 与命令即可远程执行。

## 原理

- **隐藏服务绕过 Web 认证**：该后门不在 Web 管理界面暴露，而是由固件内的 `igdmtpd` 在 53413/UDP 上监听；攻击面独立于管理员口令与 Web 鉴权。
- **认证只认硬编码用户名**：`mptlogin(const char *a1)` 的逻辑是 `if (!strcmp(a1, "netcore")) { "Login succeeded!\r\n"; return 0; } else { "Login incorrect!\r\n"; "Login:"; return 53413; }`——只要用户名字段为 `netcore` 即视为登录成功，没有口令校验。
- **命令执行路径**：命令处理函数从协议参数中取出字符串 `va2`，调用 `popen(va2, "r")` 启动 shell 执行，循环 `read` 输出后通过 `sendto` 发回客户端（`sendto(a1, va1, v8 + 8, 0, ...)`），即命令输出直接回显到 UDP 客户端。
- **为什么成立**：厂商调试/维护后门被写死在 daemon 中且随全系列固件发布，认证与命令执行都固定；UDP 无连接、无需会话，命中端口即可尝试。
- **边界**：原文只给出反编译片段（认证比较与 popen/sendto 调用），未给出完整报文格式与实测回显；协议细节需按目标固件的 `igdmtpd` 逆向补齐。

## 触发条件

- 目标设备运行包含 `igdmtpd` 53413/UDP 后门的磊科（NetCore）固件（原文称影响全系列路由器）。
- 53413/UDP 可从攻击者网络访问（LAN 内或公网暴露）。
- 设备未升级到移除该后门的固件版本。

## 利用步骤

1. 对目标做 UDP 端口探测：`nmap -sU -p 53413 <target>`，确认端口开放/有响应。
2. 对固件中的 `igdmtpd` 做逆向，确认 `mptlogin` 的 `netcore` 硬编码比较与 `popen` 命令处理函数，还原报文结构（用户名/命令字段位置）。
3. 按还原的格式发送含 `netcore` 的登录报文，收到 `Login succeeded!` 类回显即认证通过。
4. 发送命令（如 `id`、`uname -a`），从 UDP 回包读取 `popen` 执行结果，确认命令执行。
5. 记录端口、固件与回显作为证据；仅在授权环境验证，避免对生产设备执行破坏性命令。

## PoC

原文未给出完整协议与可执行 PoC，仅给出反编译证据：

```c
// 认证函数（反编译示意）
int mptlogin(const char *a1) {
    if (!strcmp(a1, "netcore")) {
        msglen += snprintf(&msgbuf[msglen], 1488 - msglen, "Login succeeded!\r\n");
        return 0;
    } else {
        if (*a1)
            msglen += snprintf(&msgbuf[msglen], 1488 - msglen, "Login incorrect!\r\n");
        msglen += snprintf(&msgbuf[msglen], 1488 - msglen, "Login:");
        return 53413;
    }
}

// 命令处理（反编译示意）
v2 = popen((const char *)va2, "r");
...
v8 = read(v2, va2, 0x5D3u);
sendto(a1, va1, v8 + 8, 0, (const struct sockaddr *)va, 0x10u);
```

探测骨架：

```text
nmap -sU -p 53413 <target>
# 报文格式需按目标固件 igdmtpd 逆向；认证用户名字段为 netcore
```

## 变体与关联

- 与 [[iot-tplink-wr740-httpdebug-backdoor-pty-cmd]] 的对比：同为路由器隐藏调试后门，该卡走 HTTP 隐藏 URL + 硬编码凭据 + pty 命令执行；本卡是 UDP 明文协议后门，认证仅比对用户名 `netcore`。
- 与 [[code-analysis-reverse-firmware-wayos-mqtt-ai-hardcoded-telnet-backdoor]]、[[iot-dlink-dir868lc-telnetd-alphanetworks-image-sign]] 同属固件厂商后门家族，但服务/协议/认证方式不同。
- 变体：同思路可审计其他监听非业务端口的 daemon（如 `igdmtpd`、`telnetd`、私有 UDP 服务），重点看硬编码字符串比较与 `popen`/`system` 调用。
- 边界：固件已移除 igdmtpd、53413 被防火墙/运营商阻断、或协议加了随机化字段时，需要重新逆向或改用其他入口。

## 检测与防御

- 检测：设备/边界流量中出现 53413/UDP 通信；固件中存在监听 53413 的 `igdmtpd`，反编译可见 `netcore` 字符串与 `popen` 调用；非业务端口的明文 UDP 交互。
- 防御：升级到移除后门的固件；在边界封禁 53413/UDP 及一切非业务端口；对固件做启动项与监听端口基线审计；对路由器管理面做网络隔离。
- 红队注意：该后门协议与回显依赖具体固件，未做协议还原前不要在生产环境盲发命令。
