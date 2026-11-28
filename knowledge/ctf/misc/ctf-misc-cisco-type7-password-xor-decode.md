---
id: ctf-misc-cisco-type7-password-xor-decode
title: Cisco IOS type 7 配置口令离线还原：首字节作种子 + 53 字节 xlat 表递增异或，逐对十六进制解出明文
type: scenario
domain: ctf
path: ctf/misc
technique: cisco-type7-password-xlat-xor-decode
aliases:
- Cisco type 7 解密
- Cisco Password Cracker
- cisco_decrypt
- enable password 7
- Cisco 配置密码还原
tags:
- cisco
- password-recovery
- xor
- xlat
- config
- decode
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V764
  verified_at: '2026-11-14T15:49:59+08:00'
  notes: 已对照原文与32张截图核对：type7 密文 02070D48030F1C294940041801181C0C140D0A0A20253A3B 与在线 cracker 结果一致（aishishenmadongxi@Admin）；复核卡内 53 字节 xlat 表与脚本，本地运行解出同一明文；type5/8/9 边界描述准确。原文未标注受影响版本故未设置。dedup 候选均为不同技术（new）；dup-scan 无本篇 pair。未对真实设备验证。
---

## 一句话结论

Cisco IOS 配置里的 `password 7 <hex>`（type 7）不是加密而是可逆混淆：第一个字节是种子（索引），其后每对十六进制字节与 53 字节 `xlat` 表按递增索引异或即得明文字符；拿到配置密文后无需设备即可离线还原明文口令。

## 原理

- type 7 算法（`service password-encryption` 生成）为：密文是十六进制串，`seed = int(hex[0:2], 16)`；对后续每个十六进制字节 `c`，明文 `p = c ^ xlat[seed % 53]`，然后 `seed += 1`。`xlat` 是一张固定的 53 字节表（`64 73 66 64 3b 6b 66 6f 41 ...`），对所有 Cisco 设备相同。
- 因为密钥完全公开且算法可逆，任何拿到配置的人都能秒解；它只能防止「一眼看到明文」，防不住有意解密者。
- 本地已用原案例密文验证：`02070D48030F1C294940041801181C0C140D0A0A20253A3B` 解出 `aishishenmadongxi@Admin`。
- 与 type 5（加盐 MD5，不可逆、只能爆破）、type 8/9（PBKDF2/scrypt，强哈希）不同，type 7 属于可逆编码；遇到 type 5/8/9 时需要哈希爆破而非解码。
- 常见工具：`cisco_decrypt` Python 模块、各类在线 Cisco Password Cracker，实现的就是上述逐字节异或。

## 触发条件

- 拿到 Cisco 设备配置文件或配置片段，其中出现 `enable password 7 <hex>`、`username <u> password 7 <hex>`、`password 7 <hex>` 等。
- 攻击者能在本地运行脚本（无设备、无网络依赖）。
- 若目标配置使用 `enable secret 5/8/9`，算法不同，本卡不适用。

## 利用步骤

1. 从配置中提取 `password 7` 后面的十六进制串。
2. 用现成工具或下面脚本离线解码得到明文。
3. 明文可用于登录设备（telnet/ssh/console）、尝试口令复用（同一口令常用于其他系统/VPN/管理后台）。
4. 授权测试中记录并轮换口令；不要在真实环境长期保留明文。

## PoC

```python
XLAT = bytes([
    0x64,0x73,0x66,0x64,0x3b,0x6b,0x66,0x6f,0x41,0x2c,0x2e,0x69,0x79,0x65,0x77,0x72,
    0x6b,0x6c,0x64,0x4a,0x4b,0x44,0x48,0x53,0x55,0x42,0x73,0x67,0x76,0x63,0x61,0x36,
    0x39,0x38,0x33,0x34,0x6e,0x63,0x78,0x76,0x39,0x38,0x37,0x33,0x32,0x35,0x34,0x6b,
    0x3b,0x66,0x67,0x38,0x37,
])

def cisco_type7(enc: str) -> str:
    seed = int(enc[:2], 16)
    out = []
    for i in range(2, len(enc), 2):
        out.append(chr(int(enc[i:i+2], 16) ^ XLAT[seed % len(XLAT)]))
        seed += 1
    return "".join(out)

print(cisco_type7("02070D48030F1C294940041801181C0C140D0A0A20253A3B"))
# aishishenmadongxi@Admin
```

```text
# 等价工具
pip install cisco_decrypt
python -c "from cisco_decrypt import CiscoPassword; print(CiscoPassword().decrypt('02070D48030F1C294940041801181C0C140D0A0A20253A3B'))"
```

## 变体与关联

- 变体：type 4/5（MD5 系）需要字典/暴力或彩虹表；type 8/9 使用 PBKDF2/scrypt，只能按哈希爆破。
- 关联：[[ctf-misc-h3c-huawei-des-config-password-decrypt]]（另一家网络设备的固定密钥 DES 口令还原）；[[pentest-initial-access-mysql-outfile-webshell-apache-config-webroot]] 等「配置文件泄露 → 凭据复用」链。
- 边界：配置被 `service password-encryption` 之前的明文口令不需要解密；type 7 只覆盖 Cisco IOS 传统口令字段，不解 `enable secret`。

## 检测与防御

- 检测：配置审计中搜索 `password 7`；设备配置被下载/外带的行为；用解出的口令在其他系统尝试登录的异常认证日志。
- 防御：不要使用 `password 7`，改用 `enable secret`（type 8/9 强哈希）；配置文件中避免保存可逆口令；严格限制配置文件访问与备份权限；定期轮换设备口令并禁用明文管理协议。
- 加固：集中化 TACACS+/RADIUS 认证，本地配置只保留应急账号。
