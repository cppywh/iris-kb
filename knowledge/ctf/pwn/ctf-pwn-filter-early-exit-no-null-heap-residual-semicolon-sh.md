---
id: ctf-pwn-filter-early-exit-no-null-heap-residual-semicolon-sh
title: 命令过滤器命中黑名单即 goto 提前退出未写 NUL：借未初始化堆块残留拼出 ;sh 命令注入
type: scenario
domain: ctf
path: ctf/pwn
technique: filter-early-exit-unterminated-heap-residual-command-splice
aliases:
- ping filterCommand 绕过
- 黑名单命中提前退出未写 NUL
- 堆残留拼接命令注入
- 未初始化 command 缓冲区
- goto LABEL 跳过 NUL
- ;sh 拼接 RCE
- CISCN 2023 西北 ping
tags:
- ctf
- pwn
- command-injection
- filter-bypass
- heap
- uninitialized-memory
- system
- cpp
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V704
  verified_at: '2026-11-13T22:22:54+08:00'
  notes: 已对照原文与图01-05核对：图02黑名单 qmemcpy 为 " ` - ; | & $ ! ( )；图03 先 *(a2+i)=v7 再 find 命中即 goto LABEL_7，跳过第50行 *(a2+v11)=0；图01 system(command) 后 delete[]、new char[v6+1] 未清零。EXP 两段输入（f*0x3f0+sh\0... 与 b*0x3ff+;）与原文一致，0x10 偏移使 ';' 后读到上一轮 sh\0 拼成 ping...;sh 的机理成立。hardsql 原文明确未写出 EXP、仅防守 patch，跳过合理。dedup 仅 self/related（httpd 引号拼接、ROP $0 等机制不同），无 dup-scan pair。CTF 题无受影响版本，未设置。未复现。
---

## 一句话结论

C++ 程序把 `"ping " + 用户输入` 拷进 `new char[]` 的 command 缓冲区后交给 `system()`，过滤函数逐字符拷贝、一旦命中黑名单（如 `;`）就 `goto` 提前退出，**跳过了末尾写入 NUL 的那一步**；由于 `new char[]` 不清零、上一轮命令缓冲区 free 后内容仍残留，攻击者可堆布局让未终止的 command 串继续读入上一轮留下的 `sh\0`，最终形成 `ping ...;sh` 并被 shell 解释执行，拿到 shell。

## 原理

- **漏洞形态**（C++）：`main` 读入 host 后拼出 `"ping " + host`，按该串长度 `new char[len+1]` 分配 `command`，调用 `filterCommand(combined, command)`，随后 `system(command)`，最后 `delete[] command`。
- **过滤器的缺陷**：`filterCommand` 遍历输入字符串的每个字节，先 `command[i] = input[i]`，再在本地黑名单（本例字符集含 `` " ` - ; | & $ ! ( ) ``）中查找；命中时打印 `Illegal character found in command` 并 `goto LABEL_7` 直接返回，**不执行循环后的 `command[size] = 0`**。因此 command 缓冲区在“已拷贝部分（含黑名单字符）”之后没有终止符。
- **`new char[]` 不清零**：C++ 的 `new char[n]` 是默认初始化，不保证为 0；缓冲区尾部及相邻堆内存是上一轮释放后残留的数据。程序每轮 `system()` 后 `delete[] command`，释放不清零。
- **堆残留拼接**：上一轮请求可以让某个被释放的堆块里留下 `sh\0`（`sh`、空格、`/` 都不在本例黑名单里，可以正常通过过滤；只有作为命令分隔符的 `;` 会被拦截）。通过填充长度与分配大小控制堆布局，使本轮 command 缓冲区与残留块相邻/重叠（案例中第二次分配位于第一次分配地址的前 `0x10` 处），本轮以 `;` 结尾的输入在 `goto` 后没有 NUL，字符串继续越过缓冲区边界读入残留的 `sh\0`。
- **最终命令**：`system` 拿到的字符串形如 `ping bbbb...;sh`，`;` 是 shell 的命令分隔符，`ping` 执行完后启动 `sh`，攻击者随后与这个 shell 交互即可执行任意命令。
- **为什么过滤没拦住**：黑名单检查的是“本轮输入字符串里的字符”，拼接发生在 `system` 之前的堆内存里，`;` 是命中后**被留在缓冲区里**的（先拷贝后判断），而 `sh` 来自上一轮残留、本轮根本没经过过滤。
- **成立要点**：①命中黑名单时提前退出且不写 NUL；②目标缓冲区未初始化/未清零；③攻击者可通过分配大小/填充控制堆布局，使未终止串读到可控残留内容；④最终 sink 是 `system`/`popen` 等 shell 调用。

## 触发条件

- 程序把用户输入拼接进 `system()`/`popen()` 命令，并在之前用逐字符黑名单过滤。
- 过滤实现“先拷贝、命中即提前返回”，跳过了 NUL 终止写入；目标缓冲区用未初始化的 `new char[]`/`malloc` 分配。
- 命令缓冲区在每轮后释放且不清零，攻击者可让上一轮残留数据（如 `sh`、`cat flag` 等不含黑名单字符的命令）留在堆上。
- 黑名单包含 `;`/`|`/`&` 等分隔符但残留命令本身可无黑名单字符；堆分配可被输入长度影响（控制相邻/重叠关系）。

## 利用步骤

1. 反编译定位 `main` 与 `filterCommand`：确认黑名单字符集、拷贝顺序、命中后的 `goto` 是否跳过 NUL、command 是否 `new char[]` 且未清零。
2. 构造第一段输入，把想执行的命令（如 `sh\0`）放在指定偏移、其余用非黑名单字符填充（案例 `0x3f0` 个 `f` + `sh\0` + 填充），提交后该内容随 command 块 free 残留在堆上。
3. 构造第二段输入：用填充填到目标长度，末尾放一个黑名单分隔符（案例 `0x400-1` 个 `b` + `;`），使本轮 command 分配与上一轮残留块相邻（案例偏移 `0x10`）。
4. 过滤在 `;` 处提前退出、不写 NUL，`system` 收到的字符串越过缓冲区读到残留 `sh\0`，执行 `ping ...;sh`。
5. 交互式 shell 到手后读 flag；若布局不对，调整两段长度/偏移重试（原文比赛时用 cyclic fuzz 找到可行长度）。

## PoC

```python
from pwn import *
context(os='linux', arch='amd64', log_level='debug')
io = remote('172.16.9.41', 9004)

# 第一段：在堆上留下 "sh\0"（sh 不在黑名单）
io.sendline(b'f'*0x3f0 + b'sh\0kdaakeaakfaakfuckfuckfuckffff')
# 第二段：以黑名单字符 ';' 结尾，过滤提前退出不写 NUL，
# 未终止串读到上一段残留的 "sh\0"，命令变为 ping ...;sh
io.sendline(b'b'*(0x400-1) + b';')
io.interactive()
```

```text
预期：第二段触发 "Illegal character found in command" 后 system 仍执行
`ping bbbb...;sh`，获得 shell（案例中该打法拿到一血）。
```

## 变体与关联

- **变体（分隔符选择）**：`|`、`&` 等同样在黑名单中、同样会被留在缓冲区；若残留命令可接受管道/后台语义，可替换 `;`。
- **变体（残留内容）**：上一轮残留不限于 `sh`，也可残留 `cat /flag`、`/bin/sh` 等（注意其中不能含黑名单字符）；甚至可利用其他对象的堆残留。
- **变体（无堆残留）**：若过滤器在提前退出前已把黑名单字符写到缓冲区末尾且缓冲区恰好以未初始化字节结尾，也可能直接越界读到相邻块的任何可控数据。
- **关联**：[[ctf-pwn-command-injection-filename-shell-quote-bypass]] 与 [[ctf-pwn-httpd-shell-quote-splice-sh-bin-filter-popen]] 是“shell 引号删除拼接绕过字符串黑名单”，本卡是“过滤提前退出 + 堆残留拼接”，绕过层次不同；[[ctf-pwn-heap-residual-uninitialized-read-flag]] 讲堆残留未初始化读泄 flag，本卡把堆残留用于命令拼接。
- **边界**：目标缓冲区被清零、命中黑名单后仍写 NUL、程序用 `execve` 参数数组而非 shell、或堆布局无法稳定控制时不成立。

## 检测与防御

- **检测**：代码审计中搜索“逐字符黑名单 + 命中 goto/return + 未初始化缓冲区”模式；关注 `new char[]`/`malloc` 后直接拷贝且无 `memset`/终止符的代码；运行时可观察 `system` 命令串中出现异常分隔符与拼接内容。
- **修复**：黑名单命中时拒绝整个请求并保证缓冲区以 NUL 结尾；分配后 `memset` 清零；改用参数化 `execvp`/`posix_spawn` 而非 `system`；对 host 做白名单（如仅允许 IP/域名合法字符）。
- **加固**：命令缓冲区释放前清零或使用 `std::string` 管理；避免把用户输入拼进 shell；AWD 场景可 patch 过滤逻辑或限制 `new[]` 大小（案例提到限制为 `0x19` 可防该 EXP）。
