---
id: defense-forensics-ransomware-registry-hive-log-dpapi-lsass-x25519-recovery
title: 勒索软件应急恢复：注册表 Hive 日志找回已删除的 DPAPI 私钥，内存镜像取 LSASS master key 解密，再按 X25519 ECIES 还原被加密文件
type: scenario
domain: defense
path: defense/forensics
technique: ransomware-hive-log-dpapi-lsass-x25519-file-recovery
aliases:
- ntuser.dat.LOG1 恢复
- 注册表日志 ring buffer
- DPAPI blob 恢复
- physmem2profit lsass dump
- X25519 ECIES 勒索解密
- happyropeware
- 勒索软件取证恢复
tags:
- forensics
- ransomware
- registry
- hive-log
- dpapi
- lsass
- memory-image
- x25519
- ecies
- incident-response
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:28:18+08:00'
  notes: 已对照原文 happyropeware 与图19-22核对：DPAPI blob 特征头 01000000D08C9DDF0115D1118C7A00C04FC297EB、0x124 字节 blob、mimikatz dpapi::blob 缺 master key、physmem2profit 转 LSASS minidump、sekurlsa::dpapi 取 key 后 unprotect 得 48 字节（MachineGuid+私钥）、X25519 ECIES/XSalsa20-Poly1305、HRW ADS 前16 HMAC/中32 epk/后16 tag、SealedBox 解密均与原文一致；原文未标记受影响版本。PoC 未执行
---

## 一句话结论

勒索软件把受害者 X25519 私钥用 DPAPI 保护后临时写入注册表再删除；Windows 8+ 的注册表 Hive 日志（`ntuser.dat.LOG1`）是 ring buffer，删除只写入删除标记，因此仍可在日志中按 DPAPI blob 特征搜到旧值；从内存镜像经 physmem2profit 提取 LSASS minidump、用 mimikatz 取 master key 解密该 blob 得到 MachineGuid+私钥，最后按逆向得到的 X25519 ECIES（XSalsa20-Poly1305）方案解密被加密文件，恢复 flag。

## 原理

- **注册表日志的持久化行为**：Windows 8 以后，注册表修改在刷写 Hive 前先写日志文件；日志是环形缓冲，追加写、删除记为删除标记。因此“写入后超过约一分钟再删除”的值会长期残留在 `ntuser.dat.LOG1` 中，即使当前 Hive 里已不存在。
- **DPAPI 保护**：勒索软件用 `CryptProtectData` 把 `MachineGuid || VictimSecretKey` 加密后写到 `HKCU\Control Panel\Desktop\WallpaperImageCache`，值在正常 Hive 中被删除，但 LOG1 中保留完整 DPAPI blob。
- **master key 在内存里**：用户 DPAPI master key 由 LSASS 管理；从内存镜像提取 LSASS 进程的 minidump 后，mimikatz 的 `sekurlsa::dpapi` 可列出 master key（GUID/SHA1/master key 明文），再用 `dpapi::blob /unprotect` 解密注册表 blob（不需要用户明文口令）。
- **勒索加密方案**：文件用 XSalsa20-Poly1305 加密；每个文件密钥经 X25519 ECIES 封装给受害者公钥（共享密钥过一次 HSalsa20 得 XSalsa20 key），nonce = BLAKE2B(epk || rpk)。NTFS ADS `HRW` 中保存每文件元数据：前 16 字节 HMAC、32 字节临时公钥 epk、16 字节 Poly1305 tag。
- **恢复条件**：拿到受害者私钥 + 每个文件的 HRW 元数据与密文，即可重建 `SealedBox(victim_sk).decrypt(epk + tag + data)`，还原明文；私钥来自被删除但残留在日志中的 DPAPI blob。
- **为什么这是可行的取证路径**：勒索软件作者“正确覆写文件”只影响文件内容，不改变注册表日志的 ring buffer 语义；内存镜像保留 LSASS 的 DPAPI master key；两者结合即可离线恢复。

## 触发条件

- 事件响应场景中可获得受害主机的 `C:\Users\` 文件（含 `ntuser.dat`/`NTUSER.DAT.LOG1`）与内存镜像。
- 恶意样本在运行期把密钥写入注册表并用 DPAPI 保护、随后删除；日志文件未被清理/覆盖。
- 内存镜像中 LSASS 进程可被提取（无 Credential Guard 或已绕过），能生成 minidump。
- 已知/逆向出文件加密算法与元数据布局（X25519/ECIES/XSalsa20-Poly1305、HRW ADS 格式）。
- 有对应的取证工具链（physmem2profit + Rekall 环境、mimikatz、PyNaCl）。

## 利用步骤

1. 从用户文件包中提取 `ntuser.dat` 与 `ntuser.dat.LOG1`，在 Hive 中确认目标注册表值已被删除。
2. 在 LOG1 中搜索 DPAPI blob 特征头 `01000000D08C9DDF0115D1118C7A00C04FC297EB`，提取完整 blob（原文 0x124 字节）。
3. `mimikatz dpapi::blob /in:protected_blob` 查看 blob 的 master key GUID；直接 `/unprotect` 会提示缺少 master key。
4. 在 Ubuntu 18.04 + Rekall 环境安装 physmem2profit，将内存镜像（`memory.vmem`）转换为 LSASS minidump：`python3 physmem2profit --mode dump --vmem memory.vmem --label <name>`。
5. mimikatz `sekurlsa::minidump <lsass.dmp>` + `sekurlsa::dpapi` 列出 master key；再次 `dpapi::blob /in:protected_blob /unprotect` 解密出 `MachineGuid(16) || VictimSecretKey(32)`，核对 MachineGuid 与勒索信/加密文件一致。
6. 解析被加密文件的 `HRW` ADS：取 `epk=header[16:-16]`、`tag=header[-16:]`，用 `nacl.public.SealedBox(PrivateKey(victim_sk))` 解密 `epk+tag+密文`，得到原文件。
7. 查看恢复出的文档/图片，拼出 flag；同时把私钥、blob、日志与时间线归档作为证据。

## PoC

```bash
# 1) 从 Hive 日志提取 DPAPI blob 特征
grep -abo $'\x01\x00\x00\x00\xd0\x8c\x9d\xdf\x01\x15\xd1\x11\x8a\x7a\x00\xc0\x4f\xc2\x97\xeb' ntuser.dat.LOG1

# 2) 内存镜像 → LSASS minidump
python3 physmem2profit --mode dump --vmem /work/memory.vmem --label "case"

# 3) mimikatz 取 master key 并解密 blob
#    sekurlsa::minidump case-lsass.dmp
#    sekurlsa::dpapi
#    dpapi::blob /in:protected_blob /unprotect
```

```python
from nacl.public import PrivateKey, SealedBox

with open("HRW", "rb") as f: header = f.read()
with open("flag.jpg.UCryNow", "rb") as f: data = f.read()
victim_sk = PrivateKey(bytes.fromhex("<解密出的 VictimSecretKey>"))
epk, tag = header[16:-16], header[-16:]
plain = SealedBox(victim_sk).decrypt(epk + tag + data)
open("flag.jpg", "wb").write(plain)
```

说明：结构复现的通用流程，样本算法/元数据布局按实际逆向调整；仅用于授权取证。

## 变体与关联

- 变体：私钥也可能残留在其他位置（未清理的临时文件、崩溃转储、日志/注册表其他键、页面文件）；优先做全量关键字/特征扫描。
- 变体：使用 DPAPI-NG/CNG、机器范围保护或 Credential Guard 时，master key 提取难度上升；可转向样本硬编码密钥或弱随机数分析。
- 变体：勒索算法换成 RSA/AES-GCM、ChaCha20 等时，恢复逻辑相同：找私钥/主密钥 + 解析元数据 + 解密。
- 关联：[[code-analysis-reverse-windows-swift-ransomware-x25519-xchacha20-file-encryption]]（X25519/XChaCha20 勒索样本逆向，密码方案视角）；[[defense-forensics-volatility2-userassist-execution-history]]（内存镜像取证基础）；[[ctf-forensics-keepass-kdbx-hashcat-master-crack]]（主密钥/口令恢复的同类思路）。
- 边界：Hive 日志被清理/覆盖、LSASS 不可提取、Credential Guard 生效、样本使用一次性密钥且未持久化任何副本时无法恢复。

## 检测与防御

- **预防**：启用 Credential Guard/Remote Credential Guard 保护 LSASS 秘密；勒索防护/EDR 监控注册表临时写入 DPAPI blob、NTFS ADS 写入与批量文件改名（`.UCryNow` 类后缀）。
- **取证**：第一时间保存内存镜像与 `ntuser.dat*`/日志文件，避免继续运行覆盖 Hive 日志与 LSASS；记录勒索信中的 MachineGuid/HMAC 作为关联证据。
- **恢复**：按“注册表日志 → DPAPI blob → LSASS master key → 文件私钥 → 逐文件元数据”的顺序尝试；保留原始镜像与哈希链。
- **加固**：限制用户对注册表敏感键的写入与删除审计，开启对象访问审计；备份与离线副本降低勒索影响。
