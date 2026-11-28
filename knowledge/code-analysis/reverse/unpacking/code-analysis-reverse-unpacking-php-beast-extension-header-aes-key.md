---
id: code-analysis-reverse-unpacking-php-beast-extension-header-aes-key
title: php-beast 源码加密扩展逆向：zend_compile_file 钩子定位 decrypt_file，解析文件头 entype 取 AES-128-ECB 硬编码 key 解密
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: php-beast-extension-file-header-aes-key-decrypt
aliases:
- php-beast 解密
- beast.so 逆向
- decrypt_file
- beast_get_encrypt_algo
- AES128_ECB
- PHP 扩展源码加密还原
tags:
- php
- unpacking
- php-beast
- zend-compile-file
- aes
- reverse
- deobfuscation
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:29:11+08:00'
  notes: 已对照原文与22张图核对：图07/08/09 zend_compile_file 导入与 zm_startup/zm_shutdown xref、图10 old_compile_file=cgi_compile_file、图12 decrypt_file 头校验+reallen/expire/entype（ntohl 字节序转换）、图13 头部 sign/大小/到期/加密方式=02、图14/15 beast_get_encrypt_algo(type-1 索引 ops_handler_list)、图16/17 des/aes/base64 handler 表、图18 AES128_ECB_encrypt、图19 .data key[16]、图20 CyberChef AES ECB 解出源码均与卡片一致。已修正 PoC 默认 header_len 0x10→8（php-beast 默认 sign 8 字节，保留『以实际配置为准』说明）。原文无版本，未设 versions。dedup 与 RC4 扩展/ZendGuard 等 related；dup-scan 无本卡 pair。
---

## 一句话结论

php-beast 这类 PHP 源码加密扩展通过 hook `zend_compile_file` 在编译前解密 PHP 文件；逆向 `beast.so` 时从导入表的 `zend_compile_file` 交叉引用定位启动钩子与 `cgi_compile_file`，跟到 `decrypt_file` 后按其头部布局（sign/reallen/expire/entype）解析，`entype=2` 对应 AES handler，再从 `.data` 的 `key[16]` 取出硬编码密钥，用 AES-128-ECB 即可把受保护源码完整还原（注释与格式通常也保留）。

## 原理

- **扩展替换编译入口**：PHP 把文件翻译成 opcode 的入口是函数指针 `zend_compile_file`；php-beast 在扩展启动时保存原指针并替换为自己的 `cgi_compile_file`，停止时恢复。因此所有 PHP 文件在编译前都会经过它的解密逻辑。
- **文件头布局**：`cgi_compile_file` 打开文件、读取头部，调用 `decrypt_file`。头部依次为 `encrypt_file_header_sign`（文件头标记，可配置/修改）、`reallen`（明文长度，4 字节）、`expire`（到期时间，4 字节）、`entype`（加密方式，4 字节），随后是加密内容；代码会把后三个 DWORD 从大端转换到主機序，并检查文件大小上限与是否过期（过期返回 -2）。
- **算法分发表**：`beast_get_encrypt_algo(type)` 用 `type-1` 索引 `ops_handler_list`（顺序为 `des_handler_ops`、`aes_handler_ops`、`base64_handler_ops`，越界回退到 0 号）；原文样本头部 `entype=2`，命中 `aes_handler_ops`。
- **密钥在扩展里**：AES handler 调用 `AES128_ECB_encrypt(in, key, out)`，`key` 是 `.data` 段中长度为 16 的全局数组；ECB 是对称的加解密原语，拿到 key 即可离线解密。开源实现（php-beast/tonyenc/screw-plus）还可以直接看源码和符号，逆向成本更低。
- **为什么可还原**：加密只发生在“文件 → 编译”之间，扩展必须持有 key 才能运行；随应用分发的 `.so` 就是密钥载体。解密后的源码与加密前完全一致（无额外压缩/改写时连注释和格式都保留），所以属于可完全还原的源码保护，而不是不可逆的 opcode/虚拟机保护。

## 触发条件

- 目标 PHP 应用使用了 php-beast 或同类“扩展 + 源码加密”方案，磁盘上的 PHP 文件是密文。
- 攻击者/分析者能获取对应 `.so`（LFI/任意文件读、备份、容器镜像、主机权限等）和 PHP 版本信息。
- 有 IDA/Ghidra 等逆向工具与对应 PHP 版本环境（用于验证解密结果）；样本未被额外混淆/加壳。
- 若扩展被裁剪符号且密钥被混淆，需要按 `decrypt_file` 的数据流继续追踪密钥来源。

## 利用步骤

1. 在 `php.ini`/phpinfo 的 `extension_dir` 找到 `beast.so`，连同 `php -v` 版本一起带回本地。
2. IDA 打开 `.so`，在导入表定位 `zend_compile_file`，查看交叉引用：通常有两个函数，一个启动时保存并替换指针，一个停止时恢复。
3. 跟进启动钩子，确认 `old_compile_file = zend_compile_file; zend_compile_file = cgi_compile_file;`。
4. 跟入 `cgi_compile_file`：`fopen/fread` 后调用 `decrypt_file(filename, size, &buf, &size, &free_buffer, &ops)`；返回 -2 表示文件过期。
5. 在 `decrypt_file` 中确认头部：`memcmp(header, encrypt_file_header_sign, header_length)`，随后读取 `reallen/expire/entype` 三个 DWORD（注意大端转换），再调 `beast_get_encrypt_algo(entype)`。
6. 跟 `beast_get_encrypt_algo` 与对应 handler：`entype=2` → `aes_handler_ops` → `AES128_ECB_encrypt`，参数中的 `key` 指向 `.data:key[16]`，提取 16 字节。
7. 用 AES-128-ECB 解密文件头之后的密文（CyberChef AES Decrypt / openssl / Python cryptography），得到 PHP 源码；对多文件批量处理时跳过 sign 与 12 字节头字段。
8. 若扩展是开源的，可直接读源码确认头部结构与算法；若需自动批量还原，可编写 PHP 扩展 hook `zend_compile_file` 或直接修改 PHP 源码的 `compile_file`（注意扩展加载顺序）。

## PoC

```python
from Crypto.Cipher import AES

# 原文样本：头部 sign + reallen/expire/entype(均 4 字节，大端) + AES-128-ECB 密文
data = open("protected.php", "rb").read()
header_len = 8             # sign 长度：php-beast 默认 8 字节，sign 可修改，长度以扩展实际配置/样本为准
entype = int.from_bytes(data[header_len+8:header_len+12], "big")
assert entype == 2         # 2 -> aes_handler_ops

key = bytes.fromhex("<从 .data:key[16] 提取的 16 字节，按样本实际值替换>")
cipher = AES.new(key, AES.MODE_ECB)
body = data[header_len+12:]
plain = cipher.decrypt(body).rstrip(b"\x00")
open("restored.php", "wb").write(plain)
```

```text
IDA 路径：
Imports: zend_compile_file
  -> xref: zm_startup_beast / zm_shutdown_beast（保存/替换/恢复指针）
  -> cgi_compile_file -> decrypt_file
     -> 头部 sign/reallen/expire/entype
     -> beast_get_encrypt_algo(entype) -> ops_handler_list
     -> AES128_ECB_encrypt(in, key, out) -> .data:key[16]
```

## 变体与关联

- 同类开源方案：tonyenc、screw-plus 也是“扩展 hook 编译入口 + 对称加密源码”，头部与算法不同但逆向路径相同。
- 自定义扩展 RC4 解密源码并构造加密 Webshell 的攻防链见 [[web-php-rce-zend-extension-rc4-compile-file-encrypted-webshell]]；本卡目标是“还原受保护源码”，其扩展为开源来源保护产品。
- opcode/虚拟机类保护（ZendGuard、SourceGuardian、ionCube、Swoole Compiler）不经过“字符串解密 → 编译”路径，不能靠本卡还原；Zend Guard 的识别与 SeayDZend 批量还原见 [[code-analysis-reverse-unpacking-zend-guard-seaydzend-restore]]，opcode 反编译见 [[code-analysis-reverse-php-vld-opcode-llm-decompile]]。
- 若无法拿到 `.so`，只能从运行中的进程内存 dump 解密后的源码，或 hook `zend_compile_file` 在运行时导出明文。

## 检测与防御

- **防御方视角**：源码加密扩展的 key 随 `.so` 一起分发，拿到扩展即可还原，不能作为核心保护；对高价值代码应使用 opcode/VM 方案并把密钥放到服务端受控环境。
- **检测**：监控 Web 目录中 PHP 文件是否为密文/带异常文件头、`extension_dir` 中未知 `.so` 的加载、`zend_compile_file` 被非官方扩展 hook 的迹象（phpinfo/模块列表、文件完整性基线）。
- **响应**：发现加密扩展和密文源码外泄时，评估源码泄露范围，轮换业务密钥与凭据；对 `.so` 做哈希白名单与下发保护。
