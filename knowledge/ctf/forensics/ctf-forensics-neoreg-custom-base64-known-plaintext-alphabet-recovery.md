---
id: ctf-forensics-neoreg-custom-base64-known-plaintext-alphabet-recovery
title: Neo-reGeorg 换表 Base64 隧道流量解密：用已知 HTTP 请求头还原自定义字母表
type: scenario
domain: ctf
path: ctf/forensics
technique: neoreg-custom-base64-known-plaintext-alphabet-recovery
aliases:
- Neo-reGeorg 流量解密
- reGeorg 换表 base64
- 自定义 Base64 字母表还原
- 已知明文还原映射表
- 隧道流量取证
tags:
- ctf
- forensics
- neoreg
- base64
- known-plaintext
- traffic-analysis
- tunnel
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T12:50:31+08:00'
  notes: 已对照原文10090第27题核对：Neo-reGeorg 使用简单换表 base64，用日志中可拼出的首个 HTTP 请求明文（GET / HTTP/1.1、Host、User-Agent）与密文对齐还原大部分映射表，剩余少量映射爆破，再解密全部流量取 flag。修正记录：原文明确提示『流量换行使用的是 \n\r』，原卡写作『可能是 \r\n』，已按原文改为 \n\r 并对齐说明。dedup 与 Neo-reGeorg 部署卡、pyc 泄漏自定义 base64 卡均 related 非同链；dup-scan 未涉及。CTF 题无版本/CVE。未验证点：流量样本不在手，未实测还原。
---

## 一句话结论

Neo-reGeorg 的 HTTP 隧道通信使用自定义字母表的 Base64 变体，抓包后利用隧道内已知的固定明文（如首个 HTTP 请求的 `GET / HTTP/1.1`、Host、User-Agent 等）与对应密文逐位对齐，即可还原大部分字母映射；剩余少量歧义用候选字符爆破验证，最终完整解密隧道流量。

## 原理

- Neo-reGeorg 客户端与隧道脚本之间把请求/响应数据按自研的 Base64 换表方案编码：字符集顺序由隧道端配置的 key 决定，不是标准 `A-Za-z0-9+/`。直接按标准 Base64 解码只能得到乱码。
- 编码是逐字符替换：明文字节先按标准 Base64 映射成 6bit 索引（0–63），再按自定义字母表把索引换成字符；解码时按自定义表反向映射。只要拿到足够多的"明文字符 → 密文字符"对，就能恢复整张表。
- 隧道流量具有高可预测性：HTTP 请求行、`Host:`、`User-Agent:`、`Accept:` 等头部在会话开始时几乎固定。把已知明文的 Base64 编码结果与抓包中的密文串对齐比较，即可确定大部分映射关系。
- 剩余未覆盖的字符（如某些数字/符号）在已知明文中不出现，可用爆破：枚举候选映射解出明文，按 HTTP 结构/可读性（`flag{`、路径、头部格式）判断正确性。
- 为什么成立：换表 Base64 是确定性的逐字符替换且无扩散，已知明文长度越长，映射覆盖越完整；HTTP 协议的强结构性正好提供了长已知明文。

## 触发条件

- 已抓取 Neo-reGeorg 隧道流量（明文 HTTP 中的可疑长 Base64 串）；
- 能构造或推断出通信开头的固定明文（HTTP 请求行与常见头）；
- 加密方案为换表 Base64（无加密扩散），Neo-reGeorg 默认即此方案。

## 利用步骤

1. 在流量中定位隧道请求，提取其编码后的参数/正文（一长串自定义 Base64 字符）。
2. 拼出首个请求的已知明文，例如：
   ```
   GET / HTTP/1.1
   Host: <目标IP>
   User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:94.0) Gecko/20100101 Firefox/94.0
   ```
   注意原文提示该题流量换行实际为 `\n\r`（与常规 `\r\n` 顺序相反），需按抓包中的真实字节顺序对齐密文验证。
3. 对已知明文做标准 Base64 编码，与密文逐字符比较，记录"标准字母 → 密文字母"映射。
4. 对未出现的映射位用爆破补全：尝试候选字符，解出明文后按可读性/协议格式校验。
5. 用补全后的字母表解码全部隧道流量，还原命令与回显，提取 flag。

## PoC

无完整自动化脚本；核心流程为：

```python
import base64
known = b"GET / HTTP/1.1\r\nHost: 192.168.234.176\r\nUser-Agent: Mozilla/5.0 ..."
std = base64.b64encode(known).decode()
# 将 std 与抓包密文按位对齐，得到 std_char -> cipher_char 映射
# 对缺失索引爆破，直到解出的明文满足 HTTP 格式
```

## 变体与关联

- 同类换表 Base64 流量可用现成工具/脚本做字母表还原；若加密方案带密钥流（XOR）而非纯替换，则已知明文恢复的是密钥流而非映射表。
- 与库内自定义 Base64 TCP 协议卡（ctf-forensics-pcap-custom-base64-tcp-protocol）差异：那张卡从泄漏的 pyc 得到协议与编码表，本卡无源码泄漏，仅凭已知明文还原字母表。
- Neo-reGeorg 的部署与使用见 pentest-lateral-movement-neoreg-http-webshell-socks5-tunnel 卡。

## 检测与防御

- 防御方：隧道工具应使用带完整性校验的强加密（如 AES-GCM）而非可逆换表编码，避免流量可被已知明文还原。
- 检测：识别 Web 流量中异常长的、非标准 Base64 字符集参数；结合 UA、请求频率与固定路径模式识别 reGeorg 类隧道。
