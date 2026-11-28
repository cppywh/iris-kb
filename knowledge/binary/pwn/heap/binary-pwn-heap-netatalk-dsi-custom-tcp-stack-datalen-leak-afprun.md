---
id: binary-pwn-heap-netatalk-dsi-custom-tcp-stack-datalen-leak-afprun
title: Netatalk afpd DSI 堆溢出远程利用：自定义 TCP 栈制造发送阻塞触发 dsi_writeinit 溢出，改 datalen 借重放缓存泄露 hash_t 破 ASLR，覆写前向缓冲指针任意写并改 preauth_switch 调 afprun 得 root
type: scenario
domain: binary
path: binary/pwn/heap
technique: netatalk-dsi-heap-overflow-custom-tcp-stack-afprun
aliases:
- Netatalk DSI 堆溢出
- dsi_writeinit 溢出
- afpd 远程溢出
- AFP DSI 协议利用
- 自定义 TCP 栈
- scapy RawTCP
- 零窗口 停止 ACK
- DSI 重放缓存泄露
- preauth_switch 覆盖
- afprun root
- WD MyCloud Home 固件利用
tags:
- pwn
- heap-overflow
- netatalk
- afp
- dsi
- remote-exploit
- tcp
- scapy
- aslr-bypass
- arbitrary-write
- function-pointer
- arm
- nas
- preauth
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V718
  verified_at: '2026-11-14T02:03:39+08:00'
  notes: 已对照原文核对：DSI 16 字节头/DSI 结构（data[65536] 后依次 datalen/cmdlen/read_count/write_count/flags/socket/serversock/dsireadbuf 与 buffer/start/eof/end）、dsi_writeinit 忽略 buflen 的 memmove 与 datasize=ntohl(dsi_len)-dsi_doff 均与原文结构体/函数逐字一致；8KB recv 缓冲上限、12MB 预读缓冲、dsi_stream_write EAGAIN→dsi_peek recv(dsi->eof, end-eof) 放大路径、scapy 零窗口+停止 ACK(reply_with_ack=0)+iptables 丢 RST、约 3000 个注销命令、DSIFUNC_MAX+1、65536+4 字节改 datalen、重放缓存命中不重置 datalen 的泄露、2MB+64KB 取 hash_t(hnode_alloc/free 指针)破 ASLR、<20% 未映射崩溃概率、buffer/end/start>eof 任意写双命令包、preauth_switch 覆盖为 afprun(obj→root, commands→cmd, cmdlen→outfd) 与残留 commands+cmdlen=0 触发均与原文逐段吻合。原文仅给出目标设备固件 7.15.1-101（WD MyCloud Home，ARMv8l），属目标环境而非 Netatalk 受影响区间，且原文未点名 CVE，故不设 affected_versions、cve 置空恰当。已补环境信息到原理首条，并修正 RawTCP 伪代码中 self.dst_ip 未赋值的小问题。dedup：自命中外最高候选为 Netatalk CVE-2022-23121 AppleDouble 元数据 OOB→GOT ROP 卡（new，cosine 0.8463），同目标不同漏洞层与利用原语，非同一链；dup-scan.json 无涉及本卡 pair。未验证点：PoC 为原文机制整理未复跑，实际偏移/包序列需按固件调整。
---

## 一句话结论

Netatalk afpd 的 DSI 层 `dsi_writeinit()` 把前向缓冲数据 `memmove` 进内联 64KB 的 `dsi->data` 时忽略 `buflen`，拷贝长度取 `MIN(eof-start, datasize)`，而 `datasize = ntohl(dsi_len) - dsi_doff` 完全由客户端控制；正常接收路径只缓冲 8KB，但用 scapy 自实现最小 TCP 栈、向服务器通告零窗口并停止回 ACK，可让 afpd 的 `send()` 持续 EAGAIN 进入 `dsi_peek()`，从而把超过 64KB 的数据堆进 12MB 读前缓冲，在处理一个未知 DSI 命令时触发溢出；先溢出 4 字节改 `dsi->datalen`，利用 AFP 重放缓存命中路径回发超量数据，泄露 `dsi` 尾部堆指针与 `hash_t`（含指向 afpd 主映像的 `hnode_alloc/free` 函数指针）破 ASLR；再用更大溢出改 `dsi->buffer/end/start/eof` 获得任意地址写，把 `preauth_switch[func]` 改成 `afprun`，配合两次请求（残留的 `dsi->commands` 命令串 + `cmdlen=0`）以 root 执行 `busybox nc` 反弹 shell。afpd 以 root 运行且 DSI 在 AFP 认证之前，整个过程无需任何认证。

## 原理

- **目标与入口**：afpd 在 TCP 548 监听，父进程 accept 后 fork 子进程处理会话；会话以 16 字节 DSI 头 + 负载交换，`DSIOpenSession(4)` 之后进入 `afp_over_dsi()` 主循环。原文目标为 WD MyCloud Home（固件 7.15.1-101，ARMv8l）上的 afpd，作者指出该工作同样适用于其他系统/发行版的 Netatalk。漏洞在 DSI 层，早于 AFP 登录/guest 认证，因此禁用 guest 也不影响利用。
- **DSI 结构**：`DSI` 结构体内联 `uint8_t data[65536]` 回复缓冲，其后依次是 `datalen`、`cmdlen`、`read_count`、`write_count`、`flags`、`socket`、`serversock`、`dsireadbuf` 以及预读缓冲四指针 `buffer/start/eof/end`；接收缓冲 `commands`（默认 1MB）与预读缓冲（默认 12MB）则在堆上。溢出 `data` 就能顺序改写这些字段。
- **漏洞成因**：未知 DSI 命令走 `afp_over_dsi()` 的 default 分支，调用 `dsi_writeinit(dsi, dsi->data, DSI_DATASIZ)` / `dsi_writeflush()`。`dsi_writeinit` 的第三个参数 `buflen` 带 `_U_` 未使用；它先算 `dsi->datasize = ntohl(dsi->header.dsi_len) - dsi->header.dsi_data.dsi_doff`（两个字段都来自客户端），再 `bytes = MIN(dsi->eof - dsi->start, dsi->datasize)` 并 `memmove(buf, dsi->start, bytes)`。只要前向缓冲里可读数据超过 64KB，就溢出 `dsi->data`。
- **为什么平时到不了**：`dsi_buffered_stream_read()` 的非阻塞 `recv()` 每次最多读 8KB，普通交互下 `eof-start < 8KB`，远小于 64KB。必须另找一条能一次塞入 >64KB 的路径。
- **dsi_peek 的放大作用**：`dsi_stream_write()` 在 `send()` 返回 EAGAIN 时调用 `dsi_peek()`，后者在 select 可读时用 `recv(dsi->socket, dsi->eof, dsi->end - dsi->eof)` 继续往读前缓冲里填数据（上限是整个 12MB 缓冲）。因此让服务器的 `send()` 失败、同时保持连接可写方向仍有空间，就能把远超 8KB 的入站数据堆进缓冲。
- **为什么要自定义 TCP 栈**：要让服务器 `send()` 失败，需要让对端接收窗口为 0 且不再推进；但普通内核会正常 ACK/读数据，也会在我们伪造状态时发 RST。做法是用 scapy 在原始套接字上实现最小 TCP：手动构造带正确 seq/ack 的数据包，把通告窗口设为 0、收到服务器数据后不再回 ACK（`reply_with_ack=0`）；同时在本地用 `iptables -I OUTPUT -p tcp -d <目标> --dport 548 --tcp-flags RST RST -j DROP` 丢弃本机内核因状态不同步而发出的 RST，避免连接被拆掉。该实现不处理重传/乱序，依赖与目标同网段、链路可靠。
- **触发编排**：先发约 3000 个 `DSIFUNC_CMD` + AFP 0x14（注销）请求，使服务器不断写回复；通告零窗口并停止 ACK 后，服务器 `send()` 阻塞进入 `dsi_peek()`。此时发送一个 `dsi_len` > 64KB 的非法命令（如 `DSIFUNC_MAX+1`），其头部与负载在 `dsi_peek()` 中被 buffering，随后恢复 ACK/窗口，服务器先处理积压的注销回复、再处理该非法命令；default 分支的 `dsi_writeinit(dsi, dsi->data, ...)` 就把 >64KB 的数据 memmove 进 `dsi->data`，覆盖结构体尾部。
- **泄露：改 datalen + 重放缓存**：第一次只溢出 4 字节覆盖 `dsi->datalen`。`afp_over_dsi()` 的 DSIFUNC_CMD 分支维护一个按 `clientID % REPLAYCACHE_SIZE` 索引的重放缓存：当同一 `clientID` 且同一 AFP 命令号再次到达时走 cache 命中路径，直接取缓存结果调用 `dsi_cmdreply()`，而该路径没有把 `dsi->datalen` 重置为 `DSI_DATASIZ`；`dsi_cmdreply()` 调 `dsi_stream_send(dsi, dsi->data, dsi->datalen)`，于是按被改大的长度回发 `dsi->data` + 结构体尾部 + 后续堆数据。尾部给出 `buffer/start/eof/end` 等堆指针；继续请求约 2MB+64KB，通常能读到 `hash_create()` 分配的 `hash_t`，其中 `hash_allocnode/hash_freenode` 保存 `hnode_alloc/hnode_free` 的代码地址，从而算出 afpd 主映像的 ASLR 偏移。
- **ASLR 稳定性**：afpd 在 accept 后 fork，主映像基址由父进程决定，崩掉子进程不影响后续连接；因此可反复连接、崩溃、再泄露。约 <20% 的情况下 `dsi` 结构体后是未映射页，回发泄露时会崩掉子进程，重连即可。
- **任意写：覆写前向缓冲指针**：溢出 `dsi->buffer/end/start/eof`，把 `buffer` 设为目标写地址、`end` 设为上界；同时让 `start > eof`，这样 `dsi_writeinit()` 尾部会把 `start=eof=buffer` 复位。之后在同一 TCP 数据包内发两个 DSI 命令：第一个是哑命令，使接收走阻塞的 `dsi_stream_read → buf_read → readt()` 路径；第二个命令的负载与第一个在同一包里，非阻塞 `recv()` 会成功并把数据直接写进 `dsi->eof`（即目标地址）。由此得到"向任意地址写入受控数据"的原语。
- **控制流：preauth_switch → afprun**：`preauth_switch[]` 是静态的预认证 AFP 命令分发表，主循环通过 `(*afp_switch[function])(obj, dsi->commands, dsi->cmdlen, &dsi->data, &dsi->datalen)` 调用。把表中某一项覆盖为 `afprun(int root, char *cmd, int *outfd)` 的地址后，参数恰好错位复用：`obj` 非 NULL → `root` 非 0（afprun 会 `become_user_permanently(0,0)` 保持 root）；`dsi->commands` 是攻击者可控的命令串；`dsi->cmdlen` 需要是 NULL 或有效指针，因为 afprun 会解引用 `outfd`。无法用超长输入把 `cmdlen` 变成有效指针，但 `dsi_stream_receive()` 在请求之间不清空 `dsi->commands`，且主循环在用 `dsi->commands[0]` 前不校验 `cmdlen`：所以先发一个带命令串的请求（`<function_id> ; /sbin/busybox nc -lp <port> -e /bin/sh;`），再发一个无负载、`cmdlen=0` 的请求，最终调用等价于 `afprun(obj, "<function_id> ; nc ...", 0, ...)`——shell 先执行无效的 function_id 报错，再执行后面的 nc 反弹命令。
- **危害与边界**：afpd 以 root 运行，漏洞在认证前，因此是未授权远程 root RCE；利用依赖堆布局（泄露稳定性）、网络可控（需伪造 TCP 状态）和目标可访问（548 端口）。改 `proto_close` 等字段也是变体思路，但参数不可控，作者选择改分发表。

## 触发条件

- 目标运行受影响版本的 Netatalk afpd，TCP 548 可从攻击者网络访问，且 DSI 处理路径存在 `dsi_writeinit` 溢出（未修复版本）。
- 攻击者与目标同网段或链路可靠，可发送原始 L2/L3 包（scapy/raw socket），并能修改本机 iptables 丢弃 RST。
- 目标 fork 模型允许崩溃子进程后重连继续泄露；堆初始化使 `dsi` 结构体后可读到 `hash_t`（多数情况成立）。
- 攻击者可维持连接并控制 ACK/窗口节奏，以进入 `dsi_peek()` 阻塞路径。
- 有足够的请求配额（原文约 3000 个注销命令用于填满发送路径）与秒级到十几秒的执行窗口。

## 利用步骤

1. **协议摸底**：确认 548 端口 DSI 服务；建立连接、发 `DSIOpenSession(4)`，确认收到 DSI 回复；验证未知命令会走 default 分支。
2. **自实现 TCP 栈**：用 scapy 的 IP/TCP 层手动维护 seq/ack，禁用自动 ACK（`reply_with_ack=0`），实现"发送数据 + 接收但不回 ACK + 通告零窗口"；本地加 iptables 规则丢弃发往目标的 RST。
3. **制造发送阻塞**：批量发送约 3000 个 `DSIFUNC_CMD`（AFP 0x14 注销）请求，让服务器写回复；随后把窗口置零、停止 ACK，等待服务器 `send()` EAGAIN 并卡在 `dsi_peek()`。
4. **第一次溢出（改 datalen）**：发送一个 `DSIFUNC_MAX+1` 的非法 DSI 命令，`dsi_len` 设为 65536+4（`doff` 配合调整），让 `dsi_writeinit` 正好覆盖 `dsi->datalen`；恢复 ACK/窗口，让服务器处理该命令。
5. **泄露 ASLR**：用之前用过的 `clientID` + 同一 AFP 命令号发请求命中重放缓存，`dsi_cmdreply` 按被改大的 `datalen` 回发 `dsi->data` 及后续堆；解析回包中的 `dsi` 尾部指针与 `hash_t` 的 `hnode_alloc/free` 地址，算出 afpd 基址。若泄露过程中子进程崩溃，重连后重复。
6. **第二次溢出（改前向缓冲指针）**：新连接重新建会话，用更大溢出把 `dsi->buffer` 设为待写目标、`dsi->end` 设为上界、并令 `start > eof` 触发复位。
7. **任意写**：在同一 TCP 包中发送两个 DSI 命令，第一个哑命令迫使走阻塞读路径，第二个命令的负载被 `recv()` 写进目标地址；用该原语把 `preauth_switch[选定 function]` 覆盖为 `afprun` 地址。
8. **执行命令**：先发一个命令负载为 `<function_id> ; /sbin/busybox nc -lp <port> -e /bin/sh;` 的 DSICommand，再发一个无负载、`cmdlen=0` 的 DSICommand 触发分发表调用；`afprun` 以 root 执行命令串，得到反弹 shell。
9. **清理**：恢复被改配置/分发表（重启 afpd）或按测试要求删除；记录请求序列与回包作为证据。

## PoC

`dsi_writeinit` 的缺陷（原文关键逻辑的等价示意）：

```c
size_t dsi_writeinit(DSI *dsi, void *buf, const size_t buflen /* unused */) {
    size_t bytes = 0;
    dsi->datasize = ntohl(dsi->header.dsi_len) - dsi->header.dsi_data.dsi_doff; // 客户端可控
    if (dsi->eof > dsi->start) {
        bytes = MIN(dsi->eof - dsi->start, dsi->datasize);
        memmove(buf, dsi->start, bytes);   // buf = dsi->data[65536]，无 buflen 校验
        dsi->start += bytes;
        dsi->datasize -= bytes;
        if (dsi->start >= dsi->eof)
            dsi->start = dsi->eof = dsi->buffer;
    }
    return bytes;
}
```

自定义 TCP 栈要点（scapy 思路，未复跑）：

```python
# 伪代码：手动维护 seq/ack，窗口=0，收到数据不回 ACK
class RawTCP:
    def __init__(self, iface, dst_ip, dport):
        self.dst_ip = dst_ip; self.dport = dport
        self.seq = random.randint(0, 2**32-1); self.ack = 0
        self.reply_with_ack = 0          # 关键：停止回 ACK
        self.window = 0                  # 关键：通告零窗口
    def send(self, payload):
        send(IP(dst=self.dst_ip)/TCP(sport=54800, dport=548,
             flags="PA", seq=self.seq, ack=self.ack,
             window=self.window)/Raw(payload))
        self.seq += len(payload)
    def recv_loop(self):                 # 只读不回 ACK，必要时更新 ack 但不推进窗口
        ...
```

本地防 RST：

```bash
iptables -I OUTPUT -p tcp -d <TARGET_IP> --dport 548 --tcp-flags RST RST -j DROP
```

触发与利用的顺序：`DSIOpenSession` → 约 3000 个注销请求 → 零窗口/停 ACK → 发 `dsi_len>64KB` 的非法命令与 >64KB 原始块 → 恢复 ACK → 溢出改 `datalen` → 用旧 clientID 命中重放缓存取泄露 → 解析 `hash_t` → 新连接改 `buffer/end` → 双命令包任意写 `preauth_switch` → 命令串 + 空负载请求触发 `afprun`。

说明：PoC 为原文机制的最小整理，函数名与流程依原文描述；未在本机复跑，实际偏移与包序列需按目标固件调整。

## 变体与关联

- **同目标其他漏洞**：Netatalk AppleDouble 元数据偏移/长度未校验导致 mmap 相对写、栈泄露与 GOT 劫持 ROP 到 `afprun_bg`，见 [[binary-pwn-rop-netatalk-cve-2022-23121-appledouble-metadata-oob-got-afprun]]（同为 afpd、同样以 afprun 收尾，但漏洞层与利用原语不同：那是文件元数据解析、本卡是 DSI 网络层堆溢出）。
- **网络阻塞原语的另一用法**：用 TCP 发送缓冲阻塞放大服务端 TOCTOU 竞态窗口见 [[binary-pwn-tcp-send-buffer-block-toctou-race-window]]；本卡不是放大竞态，而是借 `send()` 阻塞进入 `dsi_peek()` 把超量入站数据堆进读前缓冲。
- **堆溢出到控制流**：本卡不依赖堆元数据（tcache/fastbin），而是直接溢出入站缓冲区后面的内联结构体字段，用"破坏自身状态对象"的方式获得泄露、任意写与函数指针覆盖；同类思路可对照堆上结构体函数指针覆盖类卡片（如 [[binary-pwn-heap-cgi-vpn-strcpy-custom-ptr-callback-hijack]]）。
- **变体**：不发注销命令而用其他会产生大回复的 AFP 命令制造发送路径；用 `proto_close` 等回调字段代替分发表（参数可控性差）；把泄露对象换成其他含代码指针的堆结构；在 x86/ARM 上只需调整指针对齐与地址解释。
- **边界**：目标已修补 `dsi_writeinit` 长度校验、无法发送原始包、网络中间设备改写窗口/ACK、堆布局使 `hash_t` 不可达或 `dsi` 后未映射页概率高时，链失败或需重试；自定义 TCP 栈不处理重传/乱序，跨公网不可靠。

## 检测与防御

- **补丁与暴露面**：升级 Netatalk 到修复版本；不将 548 端口暴露到不可信网络，限制 AFP 仅内网/受信主机；afpd 不以 root 运行（降低 RCE 后权限）。
- **网络侧**：检测异常的 TCP 行为——客户端通告零窗口后长时间不 ACK、源端持续发送而不推进确认、同一连接中大量注销命令与超长 DSI 负载；对 DSI 负载长度字段（`dsi_len`/`dsi_doff`）做边界校验的协议代理/IDS 规则。
- **主机侧**：afpd 子进程异常崩溃/重启、同一 IP 反复短连接、afpd 进程创建 `/bin/sh`/`busybox nc` 子进程、548 端口出现反弹连接；开启 core dump/审计记录崩溃上下文。
- **防御纵深**：ASLR 只能提高泄露成本（本链通过重放缓存泄露绕过）；编译期启用 stack protector/RELRO 对堆结构体溢出帮助有限；关键是长度校验修复与最小权限。
- **响应**：隔离主机、抓取 afpd 进程内存与网络流量、核对 preauth_switch/DSI 结构体是否被改；排查同网段其他 Netatalk 设备与固件版本。
