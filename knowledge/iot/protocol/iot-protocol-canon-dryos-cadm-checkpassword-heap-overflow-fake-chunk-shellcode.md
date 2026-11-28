---
id: iot-protocol-canon-dryos-cadm-checkpassword-heap-overflow-fake-chunk-shellcode
title: 佳能打印机 DryOS CADM 密码校验堆溢出：428 字节对象内联缓冲区长度未校验，best-fit 分配器伪造块占用 CADM 处理表执行 shellcode
type: scenario
domain: iot
path: iot/protocol
technique: canon-dryos-cadm-checkpassword-heap-overflow-fake-chunk-rce
aliases:
- CADM 0x83 堆溢出
- pjcc_act_checkUserPassword2
- DryOS best-fit 分配器利用
- 伪造空闲块任意分配
- pjcc_act_echo 函数指针
- 佳能打印机 Pwn2Own
- DryOS framebuffer shellcode
tags:
- iot
- printer
- canon
- dryos
- cadm
- heap-overflow
- best-fit
- freelist
- fake-chunk
- arbitrary-allocation
- function-pointer
- shellcode
- pwn2own
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: 'Canon ImageCLASS MF644Cdw 固件 10.02 / DryOS 2.3 release #0059'
verification:
  verified_by: verifier-V720
  verified_at: '2026-11-14T03:08:17+08:00'
  notes: 已对照原文与13张截图核对：CADM消息/0x83载荷格式、428字节结构、freelist/0x44557b14伪造块、netSocket等地址、0x100 sin_family、0x40900000帧缓冲、屏幕10.02均吻合；已将无原文依据的'厂商已修复/多枚CVE'改为按公告核对；未复跑利用
---

## 一句话结论

佳能打印机 CADM 管理协议的密码校验操作（operation code 0x83，处理函数 `pjcc_act_checkUserPassword2`）先 `pjcc_zeroAlloc(428)` 分配含 `buffer[256]`、`salt[32]`、`hash[128]` 内联缓冲区的对象，再用各 1 字节长度字段调用 `pjcc_dec_buffer` 拷贝，却不校验长度：攻击者把 `buffer_len`/`salt_len`/`hash_len` 设大，即可从 hash 一路溢出到相邻堆块的元数据。把相邻空闲块的 `next` 指针改成指向固定地址 0x44557b14 的伪造块（该处内存恰有极大 size 与 NULL next），再发送一个大的 CADM 回显包触发大分配，best-fit 分配器就会把伪造块返回给攻击者；用回显包数据覆盖 CADM 状态/处理函数表（保留原值避免破坏状态机），只把 `pjcc_act_echo` 处理函数指针改成回显包内 shellcode 的地址，随后处理回显消息时即执行 shellcode。原文的 shellcode 通过 `netSocket/netConnect/netRecv` 从 TCP 读取图片并写入 0x40900000 的 800x480x3 帧缓冲区，在打印机屏幕上显示图案。

## 原理

- **CADM 消息格式**：`magic 0xCDCA | version | flag | operation code | block number | param len | ... | channel number | data`；不同 operation code 分发到 `pjcc_handlers` 表中的 decode/encode/release 等函数指针。0x83 对应密码校验。
- **漏洞对象**：`pjcc_checkpassword_payload` 布局为 `type(1) | field_4 | buffer_len(1) | buffer[256] | salt[32] | salt_len(1) | hash[128] | hash_len(1)`，总分配 428 字节。解码时先读 `buffer_len` 再 `pjcc_dec_buffer(a1, buffer_len, buffer, ...)`，salt、hash 同样按各自的 1 字节长度拷贝；三个长度都没有与目标缓冲区容量比较，`buffer_len>256` 覆盖 salt，`salt_len>32` 覆盖 hash，`hash_len>128` 则越过对象边界写入相邻堆块（salt/hash 缓冲区是原文标注的溢出点）。
- **DryOS 分配器**：单链表 best-fit，freelist 头在固定地址 0x45f17540；空闲块元数据约 40 字节（`FREE` 魔数、size、next），按地址排序；分配时遍历链表取第一个满足大小的块，若剩余空间大于元数据大小则分割；释放时插回链表并与相邻空闲块合并。分配器不校验 `FREE` 魔数，也不校验 size/next 合理性。
- **利用原语**：溢出覆盖相邻**空闲块**的 `next` 字段，把它指向 0x44557b14；该地址位于多个 CADM 结构（状态机、处理函数等）之前，+4 处的内存值很大可当作 size，+8 处为 NULL 可终止链表。随后发送大的 CADM 回显包请求大块内存，分配器沿 freelist 走到被改写的空闲块，再看它的 next（伪造块）满足大 size，于是返回 0x44557b14，造成攻击者数据与 CADM 结构重叠——即在任意地址强制后续分配。
- **堆整形**：先用 HTTPS 管理界面请求制造堆分片，再插入大块，让易受攻击对象从大块中分配；释放后该块回到 freelist，避免伪造块在早期被其他分配消耗。分配/释放顺序靠 HTTPS 请求控制，`!hd` DryShell 命令可转储 freelist 验证布局。
- **提权到代码执行**：用回显包数据把 CADM 状态机与处理函数表按原内容重写（避免破坏），只把 `pjcc_act_echo` 的 handler 指针改为包内 shellcode 地址；CADM 处理回显请求时调用该指针进入 shellcode。原文 shellcode 调用的 DryOS 网络函数为 `netSocket(0x424bbfb4)`、`netConnect(0x424bc298)`、`netRecv(0x424bc554)`，`sockaddr_in.sin_family` 必须设为 0x100（不是 Linux 的 0x02）表示 AF_INET；shellcode 在无限循环里 `netRecv`，DryOS 仍能进行任务切换，因此只有 CADM 服务受影响。
- **帧缓冲**：LCD 帧缓冲映射在 0x40900000，分辨率 800x480，每像素 3 字节 RGB；可用 DryShell `xm 0x40900000 l 0x40900000 0x00ff00 f` 把首像素写绿验证。shellcode 从 socket 接收图片像素后逐字节写帧缓冲即可显示图案。
- **边界**：需要固定/可预测的堆地址与函数指针地址（嵌入式固件非 PIE/无 ASLR 式的稳定布局），以及对 CADM 服务的网络可达；不同固件版本的地址、结构偏移、处理表布局会变化。原文未给出完整脚本（代码在作者仓库），关键利用参数按目标固件核对。

## 触发条件

- 目标为佳能打印机（原文 ImageCLASS MF644Cdw 固件 10.02），CADM 服务端口默认可达：TCP 9007/9013/47545/47547(SSL)、UDP 47545。
- 能构造 CADM 消息（magic 0xCDCA、operation code 0x83 与回显 operation），并能发送 HTTPS 管理界面请求做堆整形。
- 需要知道目标固件的 CADM 结构地址、处理函数表地址、freelist 头与可用 gadget/函数地址（固定布局或已通过固件分析获得）。
- 不需要认证（密码校验处理在认证之前），网络可达即可触发。

## 利用步骤

1. 逆向固件定位 CADM 处理函数：`pjcc_act_checkUserPassword2`（原文 0x4198ecf0）与 `pjcc_handlers` 表；确认 `pjcc_checkpassword_payload` 的 428 字节布局与三个长度字段。
2. 用 HTTPS 请求管理界面做堆分片，再分配大块；用 DryShell `!hd` 转储 freelist，确认易受攻击对象所在块与相邻空闲块位置。
3. 构造 operation 0x83 的 CADM 包：设置 `buffer_len`/`salt_len`/`hash_len` 超出对应内联缓冲区，使 `hash` 拷贝越过对象边界，覆盖相邻空闲块的 `next` 为 0x44557b14。
4. 发送大的 CADM 回显请求，让分配器取到伪造块（0x44557b14 处大 size、NULL next），返回与 CADM 结构重叠的缓冲区。
5. 在回显包负载中按原始值重写 CADM 状态/处理表，只把 `pjcc_act_echo` handler 改为负载内 shellcode 地址；把 shellcode 一并放入包中。
6. 触发 `pjcc_act_echo`（处理回显消息）执行 shellcode；原文 shellcode 通过 TCP 读取图片并写 0x40900000 帧缓冲区，在 LCD 上显示图案。
7. 变体：shellcode 中创建正式 DryOS 任务并恢复被劫持函数上下文，避免只依赖无限循环的 `netRecv`。

## PoC

```c
/* 漏洞解码路径（原文片段） */
uint32_t pjcc_dec_ope_checkUserPassword2(int *a1, int a2, int *a3) {
    alloc = (pjcc_checkpassword_payload *)pjcc_zeroAlloc(428);
    pjcc_checkpass_obj = alloc;
    v7  = pjcc_dec_ubyte(a1, alloc);
    v12 = pjcc_dec_ulong(a1, (int)&pjcc_checkpass_obj->field_4);
    v14 = pjcc_dec_ubyte(a1, &pjcc_checkpass_obj->buffer_len);
    v17 = pjcc_dec_buffer(a1, pjcc_checkpass_obj->buffer_len,
                           (char *)pjcc_checkpass_obj->buffer, v15);   /* 无长度校验 */
    v19 = pjcc_dec_ubyte(a1, &pjcc_checkpass_obj->salt_len);
    v22 = pjcc_dec_buffer(a1, pjcc_checkpass_obj->salt_len,
                           (char *)pjcc_checkpass_obj->salt, v20);     /* 无长度校验 */
    v24 = pjcc_dec_ubyte(a1, &pjcc_checkpass_obj->hash_len);
    result = pjcc_dec_buffer(a1, pjcc_checkpass_obj->hash_len,
                             (char *)pjcc_checkpass_obj->hash, v25);   /* 无长度校验，可溢出对象 */
}

struct pjcc_checkpassword_payload {
    uint8_t type;
    uint8_t field_4;
    uint8_t buffer_len;
    uint8_t buffer[256];
    uint8_t salt[32];
    uint8_t salt_len;
    uint8_t hash[128];
    uint8_t hash_len;
};
```

```text
DryOS freelist 布局（原文 !hd 输出示例）：
magic=0x0        size=0x5ff930  next=0x49c1dc88
magic=0x46524545 size=0x48      next=0x49c1e7c0
magic=0x46524545 size=0x78      next=0x49c30e50
...
伪造目标：0x44557b14（+4 大 size 作 size 字段，+8 为 NULL next，位于 CADM 结构之前）
```

```text
帧缓冲验证（DryShell）：
Dry> xm 0x40900000 l 0x40900000 0x00ff00 f
# LCD 首像素变绿；800x480x3 字节 RGB 帧缓冲
```

原文利用效果：CADM 回显包触发被改写的 `pjcc_act_echo` 处理函数，shellcode 在打印机屏幕显示图片。完整利用代码在作者公开仓库，未在本机复跑。

## 变体与关联

- **同设备其他漏洞**：[[iot-protocol-canon-dryos-netbios-name-parser-heap-overflow-function-pointer-rce]]（NetBIOS 名称解析 2 字节 WWW 改 `pjcc_dec_ope_echo`，与本卡同一 CADM 处理体系但漏洞与利用原语不同）。
- **分配器原语类比**：自定义 best-fit 单链表 freelist 不校验魔数/next，伪造块实现任意地址分配，与其他自研分配器卡（如 [[ctf-pwn-custom-freelist-uaf-unchecked-next-arbitrary-alloc-function-table]]）思路一致；但本卡是真实打印机固件上的完整网络 RCE。
- **变体**：不覆盖回显 handler，也可覆盖其他 CADM 处理函数或状态机；可把 shellcode 改为反弹 shell、读取文件、篡改打印内容等；不同固件版本需重新定位地址。
- **边界**：堆布局依赖管理界面请求与分配器行为，失败时用 `!hd` 逐步验证；Capsicum 类沙盒不存在于 DryOS，但新版固件可能修复或增加校验。

## 检测与防御

- 升级到厂商最新固件（原文未给出修复版本与 CVE 编号，具体修复情况需按佳能公告核对）。
- 网络侧：限制 CADM 端口（9007/9013/47545/47547/47545 UDP）与管理界面暴露，打印机与办公网分段，禁止从不可信网络访问管理协议。
- 协议侧检测：CADM 0x83 包中 `buffer_len`/`salt_len`/`hash_len` 超出 256/32/128 的异常长度；单个会话中出现超大回显请求与异常内存分配模式；设备崩溃、屏幕异常刷新或非业务图片显示。
- 固件加固：在 `pjcc_dec_buffer` 中校验长度与目标容量、给分配器增加元数据校验与 ASLR/只读处理表、限制调试接口。
