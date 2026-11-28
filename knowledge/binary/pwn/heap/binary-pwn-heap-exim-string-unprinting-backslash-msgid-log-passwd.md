---
id: binary-pwn-heap-exim-string-unprinting-backslash-msgid-log-passwd
title: Exim CVE-2019-15846：SNI 末尾反斜杠使 string_unprinting 越界写，覆写堆中 message ID 成路径穿越串借消息日志写入 /etc/passwd 添加用户
type: scenario
domain: binary
path: binary/pwn/heap
technique: exim-string-unprinting-overflow-msgid-log-traversal
aliases:
- Exim CVE-2019-15846
- string_unprinting 溢出
- string_interpret_escape 反斜杠
- Exim SNI 溢出
- message ID 路径穿越
- Exim msglog /etc/passwd
tags:
- exim
- mta
- heap-overflow
- string-escape
- sni
- spool
- path-traversal
- privesc
- mail
- binary
cve:
- CVE-2019-15846
affected_versions: Exim 4.92.1 之前（原文：4.92.1 版本之前）
severity: critical
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V744
  verified_at: '2026-11-14T09:23:25+08:00'
  notes: 已对照原文与全部7图核对：string_interpret_escape 补丁 if (ch=='\0') return **pp、string_unprinting 的 p++ 越过 NUL 越界写、SNI→spool -H→spool_read_header 触发面、exim -q 队列进程 object 在堆上而 -Mc 在栈上、GNUTLS 3.6.0 后 SNI 检查、约250个 spool 文件制造 0x8030 gap、helo_name 塑形约束（图07）、message ID 覆写为 ../../etc/passwd 经 deliver_msglog 写文件，均与原文一致。affected_versions 'Exim 4.92.1 之前' 与原文'4.92.1版本之前'一致，保留。原文未给出完整利用代码（提供 exgen.py 脚本），卡片已如实说明；未实际复现。dedup 与 CVE-2018-6789 卡为不同 CVE/不同 sink，判 new 成立；dup-scan.json 无涉及本卡 pair。
---

## 一句话结论

Exim 的 string_interpret_escape 处理字符串末尾反斜杠时 `ch = *(++p)` 读到终止 NUL，而调用方 string_unprinting 仍执行 `p++` 并继续复制，输出缓冲区越过 store_get 分配的长度形成无限量堆越界写；在队列运行进程中把堆里的 message ID 覆盖成路径穿越串，Exim 写消息日志时即按该 ID 拼路径把发送者地址作为内容追加到 /etc/passwd，从而添加可登录的 root 用户。

## 原理

- **漏洞函数**：string_interpret_escape 的职责是解释转义序列（如 `\62` 转成 `b`）。修复补丁在 `ch = *(++p);` 之后加了 `if (ch == '\0') return **pp;`——反斜杠是字符串最后一个字符时不应解释。缺少该判断时，指针在函数内前进到终止 NUL 并返回，而调用方仍继续推进自己的指针。
- **调用方越界**：string_unprinting 先用 `len = Ustrlen(s) + 1; ss = store_get(len);` 分配输出缓冲区，循环体为 `while (*p) { if (*p == '\\') { *q++ = string_interpret_escape(&p); p++; } ... }`。输入以 `\` 结尾时，string_interpret_escape 读到 NUL 返回，外层 `p++` 越过 NUL，循环继续读（read 指针继续前进）并继续往 q 写，输出缓冲区因此越过 store_get 分配的边界；且 NUL 也被复制进输出缓冲但不终止处理。原文指出可覆写的数据量没有上限：read 指针会读取写入的所有数据，在前面堆叠更多反斜杠即可把输出写到缓冲区的任意后续地址；空字节可用 `\x00` 编码写入。
- **为什么先分配长度不够的缓冲**：分配长度来自输入串长度，而实际复制长度因上述指针错位可超过输入长度，形成堆溢出。
- **触发入口**：SNI 位于 TLS 握手参数中，会被 Exim 接收进程写入 spool 文件（`-H` 消息头文件）；发送/投递进程读取 spool 头时，spool_read_header 调用 string_unprinting，漏洞在此触发。原文选择攻击队列运行进程（`exim -q` 的后台任务）而非 `exim -Mc` 直接投递，因为队列进程里 message ID 存在堆上，直接投递时存在栈上。
- **对齐条件**：输入缓冲区与输出缓冲区必须属于同一个 storeblock，且 store_get 的地址要落在 storeblock 内 8 字节边界，才能让越界写跨过块边界；调用 string_unprinting 时输入缓冲区大小可能有限，但不影响可写数据量。
- **堆塑形**：queue_get_spool_list 遍历 spool 目录时分配约 0x8030 的缓冲区、在 closedir 后被释放，留下 gap；需要足够多的 spool 文件（原文实验中至少约 250 个）保证 gap 出现。随后用 spool 头里的 `helo_name` 字段（string_copy 分配）填充 current_block：要大于 current_block 剩余空间、小于 gap 减两个 SNI 的大小、使存储块满且让输入/输出 SNI 连续落在块顶部、且小于 0x4000（big_buffer 重新分配逻辑的限制）。队列运行进程还会按目标 ID 分配多个小缓冲区，它们位于 helo_name 之前。
- **覆写 message ID 到写文件**：Exim 用 message ID 构造 msglog 文件名。把堆中 message ID 改成类似 `../../../../../../etc/passwd` 的路径穿越串后，投递成功时 `deliver_msglog` 以发送者地址等内容向该路径追加日志行；构造一行合法的 passwd 记录（含密码哈希）即可添加 root 用户。原文还指出覆写 message ID 会同时破坏对应消息头，需要结合 store_reset 处理才能稳定利用；queue_run 的随机化链表使被覆写的 ID 只可能出现在队列首或尾，需要选择正确时机。

## 触发条件

- Exim 4.92.1 之前的版本；漏洞路径为 spool_read_header → string_unprinting。
- 由队列运行进程（`exim -q` 触发的后台任务）处理携带恶意 SNI 的 spool 文件时触发；`exim -Mc` 直接投递路径的 message ID 在栈上，不适用本链。
- TLS 库需允许把含末尾反斜杠的 SNI 写入 spool：原文环境为 Debian 9 老版本；GNUTLS 3.6.0 之后对 SNI 增加了值检查，连到新版 GNUTLS 时漏洞不可利用。
- 需要能够向目标 MTA 投递邮件或写入 spool 文件，并制造足够的 spool 文件数量（原文实验约 250 个）来完成堆塑形。

## 利用步骤

1. 准备与目标一致的老环境（原文用 Debian 9 2019-08 快照），确认 Exim 4.92.1 之前、GNUTLS 版本满足 SNI 不被拦截。
2. 构造邮件：在 TLS 握手的 SNI 中放入以 `\` 结尾的长串（前面可堆叠反斜杠），该值随 spool 头文件落盘；同时控制 spool 头中的 `helo_name` 长度，按上文约束填充 storeblock。
3. 制造 gap：生成至少约 250 个 spool 文件，让队列运行进程在读取目录时分配并释放 0x8030 缓冲区，留下足够的空闲间隙。
4. 触发：队列运行进程 spool_read_header 解析头时调用 string_unprinting，越界写覆盖堆中的 message ID，将其改为 `../../../../../../etc/passwd`（路径深度按 spool 目录与目标文件的实际相对关系调整，空字节用 `\x00` 编码）。
5. 投递成功时 Exim 打开 msglog 文件并向其中写日志；路径穿越使内容追加到 /etc/passwd，构造合法用户行后即可用 root 登录。
6. 调试定位（原文 GDB 记录）：`b string_unprinting` 观察 s/len/ss 与 heap chunks；`grep <message-id>` 在堆中定位 ID；在 closedir 与 queue.c 相应行下断点，可在崩溃前确认覆写时机。

## PoC

原文未给出完整利用代码，给出的是漏洞补丁、触发循环与堆塑形步骤；作者公开了 Exim-CVE-2019-15846 的 PoC 生成脚本（exgen.py）。

漏洞修复补丁（原文引用）：

```diff
@@ -236,6 +238,7 @@ const uschar *hex_digits= CUS"0123456789abcdef";
  int ch;
  const uschar *p = *pp;
  ch = *(++p);
+if (ch == '\0') return **pp;
  if (isdigit(ch) && ch != '8' && ch != '9')
```

触发点调用循环（原文引用）：

```c
len = Ustrlen(s) + 1;
ss = store_get(len);

while (*p)
  {
  if (*p == '\\')
    {
    *q++ = string_interpret_escape((const uschar **)&p);
    p++;
    }
  [...]
  }
```

最小手工复现（原文测试方式，非完整利用）：

```
cp <msgid>-D /var/spool/exim4/input/<msgid>-D
cp <msgid>-H /var/spool/exim4/input/<msgid>-H
/usr/sbin/exim4 -q
# gdb --args /usr/sbin/exim4 -q
# set follow-fork-mode child; b string_unprinting
```

## 变体与关联

- 变体：任意能把带末尾反斜杠的字符串送进 string_unprinting 的输入面（不止 SNI）都值得排查；但原文的实际利用依赖 SNI → spool 头这条路径。
- 关联卡片：[[binary-pwn-heap-exim-b64-offbyone-storeblock-uaf-acl-rce]]（同一 Exim store 分配器的另一条溢出与 UAF 链，可复用 HELO/AUTH 堆塑形思路）；[[pentest-privilege-escalation-exim4-be-run-expansion]]（Exim `${run}` 本地命令执行，与本卡的日志路径穿越写文件不同）。

## 检测与防御

- 检测：TLS ClientHello 的 SNI 中出现末尾反斜杠、超长或含转义序列的异常值；spool 目录短时间内出现大量邮件；msglog 路径出现 `../` 穿越；/etc/passwd 被非管理员进程写入。
- 防御：升级到 Exim 4.92.1 或更高（补丁在 string_interpret_escape 增加 NUL 判断）；升级 GNUTLS 至 3.6.0 以上；限制 SMTP 投递来源并对 spool 目录做权限与完整性监控。
