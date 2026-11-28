---
id: binary-pwn-rop-titan-m-keymaster-importkey-digest-offset-oob-request-pointer-rop
title: Titan M Keymaster ImportKey 单字节越界写：DIGEST 参数整数只校验低字节，改写请求缓冲区指针撞 idle 栈返回地址，两段栈迁移 ROP 任意读泄露 StrongBox 密钥
type: scenario
domain: binary
path: binary/pwn/rop
technique: titan-m-keymaster-importkey-digest-offset-single-byte-oob-request-pointer-hijack-rop-arbitrary-read
aliases:
- CVE-2022-20233
- Titan M 单字节越界写
- Keymaster ImportKey DIGEST 偏移
- KEYMASTER_SPI_DATA
- Titan M ROP
- StrongBox 密钥提取
- 安全芯片任意内存读
- Titan M 固件利用
tags:
- pwn
- rop
- arm32
- titan-m
- secure-element
- firmware
- keymaster
- strongbox
- android
- oob-write
- stack-pivot
cve:
- CVE-2022-20233
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: 2022 年 5 月 Pixel 安全更新引入的 Titan M 固件（2022 年 6 月 Pixel 安全更新修复）
verification:
  verified_by: verifier-V751
  verified_at: '2026-11-14T12:03:05+08:00'
  notes: 已对照原文与截图核对：DIGEST tag 0x20005、integer 40706(0x9f02)、uxtb 仅校验低字节(0x0/0x2/0x4)、strb [r7,r3] 完整32位偏移写0x01、0x14019+0xa204=0x1e21d 改请求缓冲区指针 0x192c8->0x101c8、>556字节覆盖idle栈返回地址、sub sp,#0x20 栈提升 gadget、DestroyAttestationIds 跳板 addw sp,sp,#0x878、memcpy 跳基本块绕过 src/dst=0 检查、StrongBox key blob+BeginOperation 泄漏流程及 setUserAuthenticationRequired 缓解均一致；affected_versions 按原文 2022年5月安全更新引入/6月修复，原文未给更细版本号。未在真机实测。dedup 最高候选 TEEgris KEYMST 为不同芯片/不同漏洞链，保留。
---

## 一句话结论

Titan M（Pixel 安全芯片）的 Keymaster `ImportKey` 在解析 `DIGEST` 参数时，把攻击者控制的 `integer` 字段先用 `uxtb` 取低字节做合法性检查（只允许 0x0/0x2/0x4），却用完整 32 位值作为栈缓冲区偏移执行 `strb` 写 1 字节——在无 ASLR、静态内存布局的固件上，这个「固定基址 + 任意 32 位偏移写 0x01」的原语足以改写保存 Keymaster 请求缓冲区地址的指针，使后续请求覆盖 idle 任务栈上的返回地址；再用两段式栈迁移 ROP 调用 `memcpy` 把任意可读内存复制进 SPI 响应，即可泄露 StrongBox 明文密钥与 Boot ROM 内容（CVE-2022-20233，需 root 或 SPI 物理访问）。

## 原理

- **固件基础**：Titan M 固件基于 ChromeOS EC（嵌入式控制器）OS，围绕固定栈大小的 task 构建、没有堆，任务与数据地址固定。除任务栈尾的硬编码 canary 与 MPU（同一区域不能同时可写可执行）外，没有 ASLR/PIE 等常见缓解——这使静态布局下的指针与返回地址都可预测。
- **漏洞数据流**：`ImportKeyRequest` 包含一个 `KeyParameters` 列表；处理函数循环检查每个参数的 `tag == 0x20005`（DIGEST）。命中后读取该参数的 `integer` 字段：
  ```asm
  ldr   r3,[r2,#0x0]      ; integer 字段，完整 32 位
  uxtb  r0,r3             ; 只取低字节做检查
  cmp   r0,#0x4
  bhi   error_exit
  movs  r1,#0x1
  lsl.w r0,r1,r0
  tst   r0,#0x15          ; 只允许低字节 0x0/0x2/0x4
  beq   error_exit
  strb  r1,[r7,r3]        ; 却用完整 32 位值做偏移，写入 0x01
  ```
  检查只约束低字节（0x0/0x2/0x4），高 24 位完全自由，于是在 `buffer + integer` 处写入 1 字节（值固定 0x01）。同一消息可放多个 DIGEST 参数多次触发（受 `KeyParameters` 列表最大长度限制），形成多次单字节写。
- **为什么能利用**：固件没有 ASLR，被写的栈缓冲区基址固定。文中示例缓冲区基址 0x14019、整数取 0xa204（低字节 0x04，通过检查），相加得到 0x1e21d——正好落在 `KEYMASTER_SPI_DATA` 结构中。该结构保存「传入 Keymaster 请求存放地址」的指针（默认 0x192c8）；把指针最低字节改为 0x01 后变成 0x101c8，后续 Keymaster 请求就会被存到错误位置。
- **劫持执行流**：0x101c8 附近内存被某个任务（推测是 idle）的栈使用。发送超过 556 字节的 Keymaster 请求即可覆盖该任务栈上的返回地址；在第 556 字节之后放一个合法代码地址，就能跳转到任意函数（作者用 UART 控制台打印日志确认跳转成功）。
- **ROP 与任意读**：MPU 使可写内存不可执行，无法写 shellcode，只能代码复用。先找第一阶段「栈提升」gadget：
  `sub sp,#0x20; mov r4,r0; ldr r3,[r0]; add.w r5,r4,#0x70; ldr r3,[r3,#8]; blx r3`
  保持 r0 指向可控内存并反复调用它，可逐步抬升 sp。随后把 Keymaster `DestroyAttestationIds` 命令处理程序地址替换为 `pop {r4,r5,pc}`，并把一段 `addw sp,sp,#0x878; pop {...,pc}` 跳板写入 Keymaster 栈上「调用链不会覆盖」的 32 位槽位（通过 Unicorn 模拟该 handler 执行定位），触发 handler 时把 sp 迁移到最终 ROP 链所在区域。最终链在 handler 上下文中调用 `memcpy(目的, 任意可读地址, 长度)`，把目标内存复制进 Keymaster 的 SPI 响应缓冲区，再像正常 handler 一样返回 Keymaster 栈。
- **读秘密**：自定义 `memcpy` 会检查 src/dst 是否为 0；ROP 不跳函数入口，而是跳到真正执行拷贝的基本块绕过该检查。攻击者先从 Android 文件系统读取 StrongBox key blob，发送合法的 `BeginOperation` 让芯片解密并把明文密钥暂存到固定内存，再触发漏洞读走该内存，即得到 Android Keystore 最高保护级别的密钥明文。

## 触发条件

- 受影响固件：2022 年 5 月 Pixel 安全更新引入的 Titan M 固件，2022 年 6 月 Pixel 安全更新修复。
- 能向芯片发送任意 Keymaster 消息：已 root 设备（如通过 nosclient 直接与内核驱动通信），或可物理访问 SPI 总线。
- 若要泄露 StrongBox 密钥：还需能读取 Android 文件系统上的 key blob（root，或利用其他漏洞绕过 FBE/UID 访问控制）。
- 使用 `setUserAuthenticationRequired(true)` 的用户认证绑定密钥不适用：其 key blob 由用户密码派生密钥二次加密，芯片外无法解出。
- 仅用于授权测试与自有设备研究。

## 利用步骤

1. 逆向 Titan M Keymaster 任务，定位 `ImportKey` 参数解析与 `strb` 越界写，确认 `integer` 低字节受限（0x0/0x2/0x4）而高 24 位任意。
2. 按 `keymaster.proto` 构造最小触发消息：带 `ALGORITHM=4` 与 `DIGEST` integer=40706（0x9F02，低字节 0x02），通过 nosclient 发送，确认崩溃/异常返回（模拟环境中为 `UC_ERR_WRITE_UNMAPPED`）。
3. 在 Ghidra 中枚举所有可写地址，选目标 `KEYMASTER_SPI_DATA`（0x1e21d），把请求缓冲区指针 0x192c8 的末字节改成 0x01（0x101c8）。
4. 发送远大于 556 字节的 Keymaster 请求，把第 556 字节之后的位置换成目标函数地址，借 idle 任务栈返回地址劫持执行流；用 UART 控制台日志确认跳转成功。
5. 构造两段式 ROP：第一阶段用 `sub sp,#0x20; ...; blx r3` 反复抬栈并在可控内存布置后续 gadget；替换 `DestroyAttestationIds` 处理程序为 `pop {r4,r5,pc}`，在 Keymaster 栈未被覆盖的槽位写入 `addw sp,sp,#0x878; pop {...,pc}` 跳板，迁移到最终链。
6. 最终链在 handler 上下文调用 `memcpy`（跳到拷贝基本块以绕过 src/dst 为 0 的检查），把目标内存复制进 SPI 响应。
7. 对 StrongBox：读取目标应用的 key blob → 发送合法 `BeginOperation`（让芯片解密并暂存明文密钥）→ 触发漏洞读走该内存；复用同一 IV 即可离线解密该应用的数据。

## PoC

```text
# 触发越界写的最小 ImportKey 消息（fuzz 发现时的原始用例）
ImportKeyRequest
params {
  params { tag: ALGORITHM integer: 4 }
  params { tag: DIGEST integer: 40706 }   # 0x9F02，低字节 0x02 通过检查
}
symmetric_key { material: "<1h5\003H\232@\233" }
```

```asm
; 漏洞点（ARM32 Thumb）
ldr   r3,[r2,#0x0]      ; KeyParameter.integer，完整 32 位
uxtb  r0,r3
cmp   r0,#0x4
bhi   error_exit
movs  r1,#0x1
lsl.w r0,r1,r0
tst   r0,#0x15          ; 仅低字节 0x0/0x2/0x4 合法
beq   error_exit
strb  r1,[r7,r3]        ; buffer + 完整 32 位值，写 0x01
```

```text
# 利用数值（文中示例）
缓冲区基址 0x14019 + integer 0xa204 = 0x1e21d   # KEYMASTER_SPI_DATA
[0x1e21d] 写入 0x01 => 请求缓冲区指针 0x192c8 -> 0x101c8
# 后续请求被写到 idle 任务栈区域；>556 字节处放代码地址劫持返回地址
```

## 变体与关联

- 变体：携带 `KeyParameters` 的多种消息存在不同代码路径可触发同一 sink；多个 DIGEST 参数可做多次单字节写，也可改大小变量等其他目标。
- 变体：可用的栈提升 gadget 只找到一个；寄存器/空间约束不同时需另找栈迁移 gadget。
- 关联：[[code-analysis-dynamic-fuzzing-titan-m-unicorn-aflpp-protobuf-task-harness]]（发现该漏洞的仿真模糊测试方法）、[[iot-hardware-titan-m-uart-console-suzyq-solder-pin]]（利用开发使用的 UART 控制台）、[[binary-pwn-stack-teegris-keymst-rsa-pubexp-overflow-secure-world-rop]]（另一安全芯片/TEE 的 ROP 利用）、[[binary-pwn-rop-arm32-composed-gadget-r0-from-r7-blx-r3]]（ARM32 组合 gadget 控制 r0 后 blx r3 的同类思路）。

## 检测与防御

- 检测：Keymaster 侧对 `DIGEST` 等算法参数的 `integer` 做类型/枚举校验，出现远超合法范围的大整数或同一消息多个 DIGEST 参数即告警；监控 ImportKey 异常返回与芯片崩溃；设备侧检测 root 与 SPI 物理访问。
- 防御：安装 2022 年 6 月补丁；偏移使用前对整个 32 位值与缓冲区边界做校验（不能只 `uxtb` 低字节）；DIGEST 属枚举型 tag，应按枚举值校验而非任意 integer；对高价值密钥使用 `setUserAuthenticationRequired(true)` 绑定用户认证。
- 说明：本文是 Titan M 固件上的完整利用链（越界写 → 指针篡改 → 栈劫持 → ROP 任意读 → StrongBox 密钥泄露），severity high、confidence high（公开研究含真实芯片演示）；未在当前环境实测，PoC 未执行。
