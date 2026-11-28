---
id: binary-pwn-stack-win64-gs-aslr-leak-ntdll-ret2dll
title: Windows x64 栈溢出绕过 GS/ASLR：puts 泄露 StackCookie 与返回地址，ntdll gadget 做 ret2dll 调 ucrtbase system
type: scenario
domain: binary
path: binary/pwn/stack
technique: win64-stack-overflow-gs-aslr-leak-ntdll-rop-ret2dll
aliases:
- Windows x64 栈溢出
- GS 绕过 StackCookie 泄露
- win pwn ASLR 绕过
- ntdll gadget ROP
- ret2dll ucrtbase system
tags:
- windows
- pwn
- stack-overflow
- gs
- stackcookie
- aslr
- rop
- ntdll
- ret2dll
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V795
  verified_at: '2026-11-15T02:13:10+08:00'
  notes: 已对照原文与checksec图核对：GS入口xor rsp存cookie/返回前校验、0x100泄露StackCookie(0x24471d701f43)、0x118泄露返回地址(binary_base 0x7ff60c4c0000, -0x12F4)、0x180泄露ntdll(-0x485b)、security_cookie .data泄露与 new_rsp=old_rsp+0x160 重算cookie、ntdll pop rcx/rbx/rdx gadget、puts泄露ucrtbase(-0x7650)后system(0xBCB20)/cmd(0xE0020) 最终交互shell，均与原文一致；原文在ARM Win11 x64转译环境实测，卡内已注明。与既有GS双写/vtable/SEH/32位ASLR部分覆盖卡为不同绕过路线，dedup related/new，新增成立。无版本区间、无CVE。
---

## 一句话结论

Windows x64 程序同时开启 GS（StackCookie）与 ASLR、但存在栈溢出且会把用户缓冲区用 `puts` 输出时，可以分轮泄露：先用恰好填满缓冲区的输入让 `puts` 越界读出 `StackCookie` 与保存的返回地址，算出 binary base 后返回到 main 重打；再从栈上泄露 ntdll 地址、从 .data 泄露原始 `__security_cookie`，按 `cookie = security_cookie ^ rsp` 重算每轮 cookie，最后用 ntdll 里的 `pop rcx/rbx/rdx` gadget 构造 ROP，泄露 IAT/GOT 中的 ucrtbase 地址并调用 `system("cmd")` 拿 shell。

## 原理

- GS：函数入口把 `__security_cookie` 与 rsp 异或后存入栈上（`mov rax, __security_cookie; xor rax, rsp; mov [rsp+...], rax`）；函数返回前再异或 rsp 还原并与 `__security_cookie` 比较，不一致就调用 `__security_check_cookie` 终止。溢出覆盖到 cookie 时，只要写回「正确 cookie = security_cookie ^ 本轮 rsp」就能过检查。
- 泄露原语：`read(0, buf, 0x400)` 写入 256 字节缓冲区后用 `puts(buf)` 输出；输入恰好填满缓冲区、不带 NUL 时，`puts` 会继续输出栈上相邻的 cookie、保存的 rbp/返回地址，直到遇到 NUL 或换行，从而泄露指针。
- ASLR：PIE/ASLR 下返回地址低 12 位固定，泄露保存的返回地址后减去固定偏移得到 binary base；ntdll 在 main 之前已被加载，其地址也会留在栈上，泄露后算 ntdll base，用 ntdll 的 gadget 弥补主程序 gadget 不足。
- rsp 变化：每轮溢出返回到 main 后，栈帧位置会变化（原文偏移 0x160），因此 cookie 必须用新的 rsp 重算；先泄露 .data 里的 `__security_cookie` 原始值，再由上一轮 cookie 异或出旧 rsp，加偏移得到新 rsp。
- 循环控制：主程序用 `rbx` 递减控制 3 次输入循环（`dec ebx; ... test ebx,ebx; jg`），ROP 中把 rbx 置 1 才能在返回后继续执行下一次输入，延长利用轮次。
- ret2dll：不依赖 libc，而是从 IAT/GOT 泄露已加载的 ucrtbase 中某个函数地址，按固定偏移算 ucrtbase base、`system` 和 `"cmd"` 字符串地址，再以 `pop rcx; ret` 传参调用 `system`。
- 边界：栈上泄露依赖 `puts` 遇到 NUL 停止，通常能泄露 6 字节（高位为 0）；每轮 ROP 后 rsp 变化必须重算 cookie；原文在 ARM Windows 11 的 x64 转译环境实测，普通 x64 程序同样适用。

## 触发条件

- Windows x64 目标程序存在栈缓冲区溢出，且溢出前后能把用户缓冲区作为字符串输出（`puts`/`printf %s`），可越界读取栈上数据。
- 程序开启 GS 与 ASLR（PIE/High Entropy VA），但未开 SafeSEH/CFG 或 CFG 不影响该链。
- 程序有多次输入循环或可返回到入口继续利用，便于分轮泄露。
- 目标进程已加载 ntdll/ucrtbase 等系统 DLL，且 IAT/GOT 可读。

## 利用步骤

1. 第一轮发送恰好 `buffer_size` 字节（无 NUL），从 `puts` 输出中读取 6 字节 StackCookie（高位补 0）。
2. 第二轮发送 `buffer_size + 0x18` 字节覆盖保存的 rbp，让 `puts` 越过 cookie 读出返回地址，减去固定偏移得到 binary base，并算出 main 地址。
3. 构造第三轮 payload：`buffer_size` + 正确 cookie + 0x10 填充 + main，返回到 main 重新开始，同时按新 rsp 重算 cookie。
4. 再次泄露 cookie 后，用更大的填充读出栈上的 ntdll 返回地址，算 ntdll base，从 ntdll 找 `pop rcx; ret`、`pop rbx; ret`、`pop rdx; ret` gadget。
5. 泄露 binary .data 的 `__security_cookie`，用 `old_rsp = security_cookie ^ cookie` 与 `new_rsp = old_rsp + 偏移` 算出每轮的新 cookie。
6. 构造 ROP：`pop rcx; ret` + `security_cookie 地址` + `pop rbx; ret` + 1 + `puts@plt` 泄露原始 cookie；下一轮用 `new_rsp ^ security_cookie` 写 cookie，再泄露 IAT 中的 ucrtbase 函数地址。
7. 由泄露的 ucrtbase 地址算 base、`system` 和 `"cmd"` 字符串地址，`pop rcx; ret` + `"cmd"` + `system` 调用，拿交互 shell。

## PoC

关键 payload 结构（偏移按目标调整）：

```python
buf = 0x100
cookie_leak = b'a' * buf                       # puts 越界读出 cookie
ret_leak    = b'a' * (buf + 0x18)              # 覆盖 rbp 后读出返回地址
ret2main    = b'a'*buf + p64(cookie) + b'a'*0x10 + p64(main)

# 每轮 rsp 可能变化，cookie = security_cookie ^ rsp
old_rsp = security_cookie ^ cookie
new_rsp = old_rsp + 0x160
cookie2 = new_rsp ^ security_cookie

rop  = b'a'*buf + p64(cookie2) + b'a'*0x10
rop += p64(pop_rcx) + p64(read_got) + p64(puts_plt)   # 泄露 ucrtbase
rop += p64(pop_rcx) + p64(cmd_addr) + p64(system_addr) # system("cmd")
```

原文实测：泄露 `StackCookie=0x24471d701f43`、`binary_base=0x7ff60c4c0000`、`ntdll_base=0x7fff2da80000`，最终返回 `C:\Users\...\pwn>` 交互 shell。

## 变体与关联

- 变体：用 `printf("%s")`、`write` 或长度回显等手段泄露；用 `pop rdx/r8/r9` 适配更多参数；跨到 kernel32/kernelbase 的 gadget。
- 关联：[[binary-pwn-stack-win-gs-dotdata-cookie-replace-bypass]]（GS cookie 覆盖/替换的另一路线）、[[binary-pwn-stack-win-gs-vtable-overwrite-bypass]]（vtable 覆盖绕过）、[[code-analysis-reverse-windows-gs-seh-overwrite-bypass]]（SEH 覆盖绕过 GS）、[[binary-pwn-stack-win32-aslr-partial-overwrite-jmp-eax]]（32 位 ASLR 部分覆盖）。
- 边界：无输出原语、cookie 被随机化且无法泄露、只允许一次输入、CFG/CET 阻止间接调用、目标无 ntdll/ucrtbase 可用 gadget 时失效。

## 检测与防御

- 这是针对二进制程序的漏洞利用技术；防御面是编译与运行加固：启用 /GS、ASLR、CFG、CET、SafeSEH，消除栈溢出（安全函数、栈保护、代码审计），限制进程的敏感系统调用与子进程创建。
- 检测：进程异常崩溃并伴随栈破坏（GS 校验失败）、大量分轮异常输入、ROP 链导致的异常调用栈；EDR 监控 `system("cmd")` 类子进程与被利用进程的异常行为。
