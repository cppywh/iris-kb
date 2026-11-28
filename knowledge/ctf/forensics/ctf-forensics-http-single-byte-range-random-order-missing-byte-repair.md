---
id: ctf-forensics-http-single-byte-range-random-order-missing-byte-repair
title: HTTP 单字节 Range 乱序下载重组：缺失字节用压缩包口令正确性爆破修复
type: scenario
domain: ctf
path: ctf/forensics
technique: http-single-byte-range-reassembly-missing-byte-zip-password-repair
aliases:
- Range 逐字节下载重组
- HTTP Range 乱序重组
- 缺失字节爆破修复
- 单字节 Range 取证
- DNS 隧道取 ZIP 口令
tags:
- ctf
- forensics
- pcap
- http-range
- zip
- reassembly
- dns-tunnel
- brute-force
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T12:50:34+08:00'
  notes: '已对照原文10090第2题（range_download）与题目生成脚本核对：脚本对 http://172.21.249.233/flag.7z 按 random.randint(0,l) 发 Range: bytes=N-N 单字节请求，响应乱序，按偏移回填；缺失第 2349 字节，用 0x01 DNS 隧道（1.1.1.1）得到的口令 nss_yyds! 作为 oracle 枚举 0-255 修复压缩包，解出二维码后 ciphey 得 flag。修正记录：原文下载文件名为 flag.7z（7z 格式），原卡标题/PoC 按 ZIP 写（zipfile.extractall），已改为压缩包表述并用 7z t -p 作为口令/完整性 oracle（7z 亦支持 ZIP），变体处保留 ZipCrypto+bkcrack 分支。dedup 与 Content-Range+MD5 的 sqlcipher 卡 related，修复机制不同非同链；dup-scan 未涉及。CTF 题无版本/CVE。未验证点：pcap 不在手，未实测修复脚本。'
---

## 一句话结论

抓包中若大量出现 `Range: bytes=N-N` 的单字节请求且响应随机顺序，可按 Range 偏移把每个响应字节填回文件；若有字节缺失，可用同题其他通道（如 DNS 隧道）得到的压缩包口令做验证 oracle，对缺失字节枚举 0–255 并测试压缩包能否解开，从而修复出完整文件。

## 原理

- HTTP/1.1 的 `Range: bytes=N-N` 允许客户端只请求文件的第 N 个字节；服务端返回 206/200 与单个字节。若下载脚本按随机偏移逐字节抓取（生成脚本用 `random.randint(0, l)` 循环直到覆盖全部长度），抓包中响应出现的顺序与文件顺序无关，但每个响应都带有可确定的绝对偏移。
- 重组时以 `Range` 的起始偏移为索引，把响应体单字节写入对应位置，即可还原原始文件（示例为一个加密压缩包；原文生成脚本请求的文件名为 `flag.7z`，题面称其为 zip）。
- 覆盖不完整时（示例缺第 2349 字节），文件结构可能仍可识别但无法打开。若同一题的其他通道给出了压缩包口令（示例 DNS 查询向 1.1.1.1 外带 base64 分片，拼接解码得到 `password: nss_yyds!`），则该口令成为判断"某字节猜测是否正确"的 oracle：枚举 0–255，把候选字节填入缺口，尝试用口令测试解压，成功即修复正确。
- 为什么成立：单字节 Range 请求与响应一一对应、偏移自描述；压缩包解压/解密对内容高度敏感，错误字节会破坏 CRC/解密校验（7z/ZIP 均带 CRC），正确字节可被口令验证唯一命中。

## 触发条件

- 流量里存在大量单字节 `Range` 请求，响应体为单字节且顺序随机；
- 目标文件有可识别的完整性校验（压缩包 CRC/加密校验）可判断修复是否正确；
- 缺失字节数量少（1–2 个时 256/65536 枚举可行），且有可用口令或其他校验 oracle。

## 利用步骤

1. 过滤 HTTP 流量，抽取每个请求的 `Range: bytes=N-N` 与对应响应体首字节，建立偏移 → 字节表。
2. 按总长度（可从 Content-Length/Content-Range 或最大偏移推断）检查缺口位置与数量。
3. 从 DNS 隧道/其他通道恢复压缩包口令。
4. 对每个缺口枚举 0–255，填入后按实际格式用 `7z t -p<口令>`（7z 也能测试 ZIP；纯 ZIP 亦可用 `zipfile`）尝试解压；成功即确认字节。
5. 用修复后的压缩包解出二维码等载荷，继续后续解码链。

## PoC

```python
import subprocess

# offsets: {offset: byte}，由 pcap 中 Range 与响应体提取
missing = [i for i in range(total_len) if i not in offsets]
for guess in range(256):
    offsets[missing[0]] = guess
    data = bytes(offsets[i] for i in range(total_len))
    open("fixed.7z", "wb").write(data)
    # 7z t 同时支持 7z/ZIP；口令错误或字节错误都会失败
    r = subprocess.run(["7z", "t", "-pnss_yyds!", "fixed.7z"],
                       capture_output=True)
    if r.returncode == 0:
        print("byte =", guess)
        break
```

## 变体与关联

- 缺口较多时不必逐个爆破：若为 ZipCrypto ZIP，可用已知明文/结构字段做 bkcrack 恢复，或借助 CRC32 反推最后几字节；若为 7z（AES-256），则没有已知明文捷径，只能按口令 oracle 枚举缺口字节。
- 与库内 Content-Range 分片重组卡（ctf-forensics-http-range-fragment-reassembly-sqlcipher）差异：那张卡按 Content-Range 回填并用 MD5 校验；本卡是单字节随机 Range，缺失字节靠口令 oracle 爆破修复。
- DNS 分片解码部分与 ctf-forensics-dns-a-base64-label-dedup-reassemble 同族。

## 检测与防御

- 检测：审计流量中出现大量单字节 `Range` 请求、随机偏移访问同一文件、206 响应密集等异常下载模式。
- 防御：服务端可限制 Range 请求的最小粒度/频率，或对异常逐字节下载做告警；对敏感文件使用强加密与完整性校验。
