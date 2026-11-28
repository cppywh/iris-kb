---
id: web-php-rce-proc-self-maps-mem-recover-variable
title: PHP eval 后读 /proc/self/maps + /proc/self/mem：从进程内存恢复已被清空文件中的隐藏变量
type: scenario
domain: web
path: web/php/rce
technique: php-proc-self-mem-local-variable-memory-recovery
aliases:
- /proc/self/mem 读 flag
- PHP 进程内存读取
- proc self maps 内存布局
- eval 读内存变量
- 隐藏 flag 内存恢复
tags:
- php
- linux
- procfs
- memory
- eval
- post-exploitation
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T12:50:25+08:00'
  notes: 已对照原文10090第12题与img/26核对：main() 先 file_get_contents('/flag') 再 file_put_contents 清空，test() 内 eval(['eval']) 无法在语言层取局部变量，PoC 读 /proc/self/maps、fopen /proc/self/mem、fseek 后 fread 10MB 搜 flag{，与原文一致。修正记录：原卡称 $r[7] 为 [heap] 行有误，img/26 中 maps 第 8 行为匿名 rw-p 映射（7fed511af000-...），已改为按目标 maps 调整行号的表述，并补充 Zend 堆/匿名 mmap 两种落点。dedup 与 /proc/self/fd 读、Flask mem 扫描、pwn rodata 卡均 related 非同链；dup-scan 未涉及。CTF 题无版本/CVE。未验证点：PoC 未复现。
---

## 一句话结论

当敏感数据被同一 PHP 进程读入局部变量后，源文件随即被删除或清空，后续代码执行点（如 `eval`）虽无法在语言层访问该变量，仍可通过 `/proc/self/maps` 获取进程内存布局，再对 `/proc/self/mem` 按偏移读取堆内存，从残留字符串中恢复出原数据。

## 原理

- 题目代码先执行 `$flag = file_get_contents('/flag');`，随即 `file_put_contents('/flag','')` 清空文件，然后进入 `test()` 执行 `eval($_REQUEST['eval'])`。`$flag` 是 `main()` 的局部变量，`eval` 在 `test()` 作用域里无法直接引用；文件也已被清空，常规读文件拿不到。
- Linux 的 `/proc/self/` 是当前进程的虚拟文件系统：`/proc/self/maps` 列出进程地址空间中每个映射的起止地址、权限与来源（如 `/usr/local/bin/php`、`[heap]`、`[stack]`）；`/proc/self/mem` 是进程自身地址空间的二进制内容，可按绝对偏移 `fseek` 后读取。
- PHP 用 `file_get_contents` 读入的字符串驻留在进程内存中（Zend 堆或匿名 mmap 区，随分配大小与版本而异）；即使变量离开作用域、文件被覆盖，字符串内容在被回收/覆盖前仍会留在内存里。读取 maps 中 `[heap]`/匿名 `rw-p` 等可读映射的起始地址，从该地址开始 `fread` 大块内存，再搜索 `flag{` 等特征串即可恢复。
- 为什么成立：内存读取发生在同一进程内，不依赖语言层的变量可见性；`/proc/self/mem` 通常对进程自身可读，无需 root。

## 触发条件

- 目标为 Linux，PHP 进程可读 `/proc/self/maps` 与 `/proc/self/mem`（非 open_basedir 限制环境）；
- 已达到代码执行（如 `eval`、命令执行、可写 PHP 一句话），且敏感数据曾被同一进程读入内存；
- 敏感数据尚未被后续大量分配覆盖（尽早读取成功率高）。

## 利用步骤

1. 在代码执行点先读 `/proc/self/maps`，确认可读映射（`[heap]` 与匿名 `rw-p` 行等）；本地可先 `var_dump(explode("-", $mapsLine))` 观察地址范围。
2. `fopen('/proc/self/mem','r')`，对选定的 `[heap]`/匿名 `rw-p` 等可读映射起始地址做 `fseek`。
3. `fread` 一大段内存（如 10MB），输出或搜索 `flag{`、口令、密钥等特征串。
4. 若一次没命中，可按 maps 中其他 `rw-p` 映射（如 PHP 的匿名映射）逐个读取，或循环扫描所有可读区间。

## PoC

```php
?eval=$maps = file_get_contents('/proc/self/maps');
$handle = fopen('/proc/self/mem', 'r');
$r = explode(PHP_EOL, $maps);
var_dump(explode('-', $r[7])[0]);
fseek($handle, hexdec(explode('-', $r[7])[0]));
echo fread($handle, 10000000);
```

在 dump 出的内存中搜索 `flag{` 即可；`$r[7]` 为 maps 第 8 行，原文截图 img/26 中该行为匿名 `rw-p` 映射（`7fed511af000-...`，并非 `[heap]` 行），说明目标环境中字符串落在匿名 mmap 区，实际行号需按目标环境 maps 内容调整。

## 变体与关联

- 同样可用 `/proc/self/maps` + `fseek` 读 `/proc/self/mem` 定位其他进程内秘密（会话密钥、数据库口令），不仅限于 flag。
- 相关技巧：`/proc/self/fd/N` 读取仍被打开的文件句柄（文件已删除但 fd 未关）；本卡针对的是内存中的字符串而非文件。
- 与库内 Flask `/proc/self/mem` 扫描 secret key 卡（web-python-framework-flask-proc-self-mem-secret-key-scan）思路一致，语言与触发点不同。

## 检测与防御

- 生产环境禁止 `eval` 与用户可控代码执行；`disable_functions` 中追加 `file_get_contents` 无法覆盖全部读取方式，应使用 open_basedir 限制 `/proc`，或容器内屏蔽 procfs 的 mem 访问（seccomp/挂载权限）。
- 敏感数据读入后及时覆盖变量并避免长期驻留内存；密钥/flag 不应在同一进程内先读后删。
- 检测：审计对 `/proc/self/maps`、`/proc/self/mem` 的访问（PHP 层少见），以及异常的大块内存读取与 `flag{` 搜索行为。
