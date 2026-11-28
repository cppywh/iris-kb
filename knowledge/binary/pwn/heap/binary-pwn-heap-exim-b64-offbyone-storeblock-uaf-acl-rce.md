---
id: binary-pwn-heap-exim-b64-offbyone-storeblock-uaf-acl-rce
title: Exim CVE-2018-6789：b64decode 单字节堆溢出损坏 chunk size 造 storeblock UAF，重占 ACL 存储块覆写 acl_smtp_mail 经 ${run} 执行命令
type: scenario
domain: binary
path: binary/pwn/heap
technique: exim-storeblock-uaf-acl-overwrite
aliases:
- Exim CVE-2018-6789
- Exim b64decode off-by-one
- Exim storeblock UAF
- acl_smtp_mail 覆写
- Exim 堆溢出 RCE
- Exim 传输池利用
tags:
- exim
- mta
- heap-overflow
- off-by-one
- uaf
- store-allocator
- acl
- rce
- mail
- binary
cve:
- CVE-2018-6789
severity: critical
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V744
  verified_at: '2026-11-14T09:23:23+08:00'
  notes: 已对照原文与全部7图核对：storeblock 链结构（图02：chunk metadata/next/length/data）、5 阶段利用链（整形→溢出改 next 指向 ACL 块→HELO 释放→AUTH 重占覆写 acl_smtp_mail→MAIL FROM 触发 ${run}）与原文 3-1~3-5 节一致；b64decode off-by-one、AUTH CRAM-MD5 扩容、HELO a+ 绕过 smtp_reset、未知命令最多 3 个、可迁移至 CVE-2019-16928 均与原文一致。原文未显式标注受影响版本，卡片未设 affected_versions（正确）；未实际复现利用。与 CVE-2019-15846 卡不同 CVE/不同 sink，dedup 判 new 成立；dup-scan.json 无涉及本卡 pair。
---

## 一句话结论

Exim 的 base64 解码函数 b64decode 在计算解码缓冲区长度时算错一个字节，形成堆单字节溢出；扩大相邻 storeblock 的 chunk size 后，借 HELO 重置释放整条 storeblock 链制造 UAF，再用 AUTH 命令申请到原 ACL 存储块的空间并覆写 `acl_smtp_mail`，最终发 MAIL FROM 触发 `acl_smtp_mail` 中的 `${run{cmd}}` 扩展获得命令执行。

## 原理

- **Exim 传输池（store 分配器）**：Exim 不使用 glibc malloc 管理内部缓冲区，而是维护若干 pool（POOL_PERM 常驻配置与 ACL，POOL_MAIN 动态可释放，POOL_SEARCH 用于查询）。每个 pool 是 storeblock 链表，最小块 0x2000；块内依次是 chunk metadata、`next` 指针、`length`、数据区。`store_get` 从当前块切分空间，`store_reset` 把 yield 指针回退并释放链表后续块，`store_release`/`store_extend` 负责再分配与扩容。理解这条链表是整条利用链的基础。
- **ACL 是全局指针**：ACL 在配置中定义，从 POOL_PERM 加载到 storeblock；`acl_smtp_mail` 决定收到 MAIL FROM 时的过滤行为，而 ACL 内容支持 `${run{cmd}}` 扩展。因此只要能覆写 ACL 存储块，就能在下一封 MAIL FROM 时执行任意命令，得到代码执行。
- **单字节溢出的作用**：b64decode 的解码缓冲区长度计算偏小一字节，溢出落在相邻 chunk 的 size 字段上。沿用经典堆技巧把该 size 改大，让随后对当前块的释放/重分配操作与目标块重叠。
- **UAF 链**：溢出改写一个已分配 storeblock 的 `next` 指针，使其指向保存 ACL 的 storeblock（两者都在堆上，地址不固定，需要爆破）；再发送 HELO 命令触发 store_reset，整条 storeblock 链被释放，ACL 所在块随之进入空闲状态（UAF）；随后用多个 AUTH 命令申请同尺寸空间，重新占据该块并写入伪造的 `acl_smtp_mail`；最后发 MAIL FROM 触发 `${run}` 扩展。
- **HELO 与 AUTH 的塑形作用**（原文给出两个漏洞共用的堆布局技巧）：未知命令错误报告会分配工作区且最多允许 3 个；HELO 会重置 storeblock 链；AUTH CRAM-MD5 的工作区可把 chunk 撑大到触发溢出；`HELO a+` 这样的无效名称会让 HELO 处理提前终止、绕过 `smtp_reset`，从而强制中途的 chunk 被释放，制造可重叠的顶部 chunk。

## 触发条件

- 目标运行存在 b64decode 单字节堆溢出（CVE-2018-6789）的 Exim 版本；原文未在正文标注具体受影响版本区间。
- 攻击者能直接连到 Exim 的 SMTP 端口发送命令序列；HELO、AUTH、MAIL FROM 等在认证前即可使用，无需有效账号。
- 堆布局需要可控或可爆破：溢出点与目标 storeblock 的相对位置、ACL 存储块的地址都影响成功率，原文强调需要合适的爆破操作。

## 利用步骤

1. 堆整形：通过发送未定义命令与 HELO 命令两次创建工作区，让漏洞存储块与目标 storeblock 在堆上相邻。
2. 从漏洞块溢出，破坏已分配 storeblock 的 `next` 指针，使其指向包含 ACL 的 storeblock（需要堆爆破）。
3. 发送 HELO 命令触发 `store_reset`：整条 storeblock 链被释放，ACL 存储块进入空闲（UAF）。
4. 发送多个 AUTH 命令重新申请该空间，覆写 `acl_smtp_mail` 内容为含 `${run{...}}` 的伪造 ACL。
5. 发送 MAIL FROM 命令触发 `acl_smtp_mail` 展开，执行任意命令。
6. 具体溢出触发点：在 Heap 整形到「顶部 chunk 正被 AUTH 使用」后，发送 `AUTH CRAM-MD5` 把工作区 chunk 扩大触发单字节溢出；接着发送 `HELO a+` 强制释放中间 chunk（提前终止 HELO、避免 `smtp_reset`），再发送比已释放 chunk 更大的 AUTH 命令，使顶部 chunk 与目标重叠。

## PoC

原文为技术笔记，未给出完整利用代码；给出的是 Heap 形态与命令序列。关键命令序列：

```
# 1) 未定义命令 + HELO 两次，建立/重置工作区（未知命令最多 3 个）
XXXX
HELO
XXXX
HELO
# 2) AUTH CRAM-MD5 扩大工作区 chunk，触发 b64decode 单字节溢出
AUTH CRAM-MD5
<base64 payload>
# 3) 无效名称提前终止 HELO，强制释放中间 chunk
HELO a+
# 4) 更大的 AUTH 命令重占空间，使顶部 chunk 重叠
AUTH ...
# 5) HELO 释放含 ACL 的 storeblock → 多轮 AUTH 重占并覆写 acl_smtp_mail → MAIL FROM 触发 ${run}
MAIL FROM:<x@y>
```

原研究团队公开了该 CVE 的利用代码（Exim-CVE-2018-6789 仓库），本文未复述其具体代码。

## 变体与关联

- 变体：原文指出 CVE-2018-6789 的 storeblock/UAF 技巧可迁移到 CVE-2019-16928（通过发送超长 HELO 命令触发的溢出）。
- 关联卡片：[[binary-pwn-heap-exim-string-unprinting-backslash-msgid-log-passwd]]（同一 Exim 分配器与 spool 解析面的另一条溢出链）；[[pentest-privilege-escalation-exim4-be-run-expansion]]（本地 `-be` 场景下的 `${run}` 扩展命令执行，与本卡远程触发面不同）。

## 检测与防御

- 检测：SMTP 会话中出现连续未定义命令、非法 HELO 名称（如 `a+`）、异常大的 AUTH CRAM-MD5 载荷，以及同一连接内 HELO 与 AUTH 反复交替，可作为利用特征告警。
- 防御：升级到已修复版本；限制 SMTP 端口暴露面；对 Exim 进程做最小权限与 spool 目录权限加固；开启编译期与运行期堆保护，降低一次性精确布局的可行性。
