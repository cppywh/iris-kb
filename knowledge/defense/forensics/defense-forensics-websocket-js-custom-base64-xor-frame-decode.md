---
id: defense-forensics-websocket-js-custom-base64-xor-frame-decode
title: WebSocket 自定义编码流量还原：导出 ws 帧并逆向 JS 自定义 base64 字母表与 XOR 进制编码
type: scenario
domain: defense
path: defense/forensics
technique: websocket-js-custom-base64-xor-traffic-decode
aliases:
- WebSocket 流量解码
- 自定义 base64 字母表
- JS XOR 进制编码
- ws 帧导出
- data-text-lines
- charCode XOR toString
- 随机填充去除
tags:
- forensics
- traffic
- websocket
- pcap
- wireshark
- base64
- xor
- javascript
- ctf
- misc
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:43:05+08:00'
  notes: 已对照原文核对：ws帧导出jq/awk/cut命令、encrypto 的 XOR→toString(25)→String.fromCharCode(122)分隔、padEnd(9,randomString(5))、自定义_keyStr、decrypto 逆函数与还原结果 WMCTF{LOL_StR1ngs_1s_F@ke_BUT 均与原文一致。核对中修正两处：原文 _keyStr 实为65字符（含'='）、每帧补齐到9位（1真实+8随机填充）而非5位填充；staging 与 knowledge 已同步修改。无版本信息。
---

## 一句话结论

从 pcap 中按 `websocket` 过滤并导出 JSON，用 jq/awk 提取每帧的 `data-text-lines` 得到密文；结合从内存镜像或前端代码恢复的 JS 逻辑，客户端把明文补随机字符后对每个字符做 `charCode ^ xor`、转成指定进制、用 `String.fromCharCode(hex+97)` 作分隔符，再用自定义 `_keyStr` 字母表做 base64；按“自定义 base64 解码 → 按分隔符切分 → 按进制 parseInt → XOR → 去掉随机填充”的顺序逆推，即可还原 WebSocket 明文。

## 原理

- **帧提取**：WebSocket 文本帧在 Wireshark 中通常解析为 `data-text-lines`（或 `websocket` 协议字段）。过滤 `websocket` 后“导出分组解析结果”为 JSON，可用 jq 读取 `._source.layers."data-text-lines"`；配合 awk 按帧间隔取行、cut 去引号，即可批量得到密文字符串。
- **客户端编码链**：样例客户端 `encrypto(res, xor, hex)` 的逻辑是：
  1. 对字符串每个字符取 `charCode`，执行 `charCode ^ xor`；
  2. 把结果 `toString(hex)`（样例 `hex=25`，即 25 进制）；
  3. 用 `String.fromCharCode(hex + 97)`（样例为字符 `z`）作为分隔符拼接各段。
  随后用 `Encode().encode` 做变种 base64：`_keyStr` 是自定义字母表（原文串共 65 字符、含 `=` 等符号，不是标准 `A-Za-z0-9+/`；编码只取前 64 个下标，解码按 `indexOf` 反查），并按 UTF-8 处理输入。
- **随机填充**：发送前 `n.padEnd(9, randomString(5))`，服务端每帧只发 1 个 flag 字符，客户端把该字符补齐到 9 位（1 位真实字符 + 8 位随机填充，填充源为 5 位随机串循环）；解码后需去掉每帧尾部随机串，且同一明文被拆成多帧（每帧一个字符或其编码片段），需要按帧顺序拼接。
- **为什么必须先拿到 JS**：分隔符、进制、XOR key 与自定义字母表都无法仅凭密文可靠推断；自定义 base64 字母表改变了 6-bit 值到字符的映射，按标准表解码会得到乱码。JS 可从内存镜像关键词搜索、前端 bundle、缓存或源码仓库获得。
- **通用性**：这是“客户端侧自定义混淆 + 标准 WebSocket 传输”的典型结构；换掉字母表、进制、密钥、分隔符即可变形，但逆推顺序不变。

## 触发条件

- 抓到包含 WebSocket 文本帧的 pcap，且帧内容为自定义编码/加密后的可打印字符串。
- 能获得编码端 JS（前端源码、内存镜像、浏览器缓存、DevTools）或已知字母表/密钥/进制。
- 每帧载荷长度有限、采用字符级编码（非压缩/加密流），可按帧独立解码后拼接。
- 仅对授权流量或在 CTF/演练环境中操作。

## 利用步骤

1. Wireshark 打开 pcap，显示过滤器输入 `websocket`，确认帧方向与载荷类型（文本帧显示为 `data-text-lines`）。
2. `File → Export Packet Dissections → As JSON` 导出；用 jq 提取 `.[]._source.layers."data-text-lines"`，按帧顺序过滤空值，得到密文列表（样例命令见 PoC）。
3. 从内存镜像/前端代码恢复客户端 JS，重点定位 `_keyStr`、`charCodeAt`、`String.fromCharCode(hex+97)`、`padEnd`、`XOR` 与 `encode` 实现。
4. 写逆函数：先用自定义 `_keyStr` 反查每个字符的 6-bit 值并还原字节（变种 base64 解码）；再按分隔符 `String.fromCharCode(hex+97)` 切分；每段按 `hex` 进制 `parseInt` 后与 `xor` 异或；`String.fromCharCode` 得到字符并拼接。
5. 去掉每帧尾部的随机填充（样例每帧补齐到 9 位，仅第 1 位为真实字符），按 WebSocket 帧顺序拼接全量明文；用已知前缀/结构校验结果。
6. 若某帧解码失败，检查分隔符字符、进制（`hex%25` 的边界）、字母表顺序与 UTF-8 处理是否一致。

## PoC

帧提取（原文命令）：

```bash
cat tc.json | jq '.[]._source.layers."data-text-lines"' | awk 'NR % 3 == 2' | cut -d '"' -f 2
```

逆函数（原文 `decrypto`，参数按目标 JS 调整）：

```javascript
function decrypto(str, xor, hex) {
  let splitStr = String.fromCharCode(hex + 97);   // 样例 hex=25 -> 'z'
  let resultList = [];
  for (let part of str.split(splitStr)) {
    let char = parseInt(part, hex);               // 25 进制
    resultList.push(String.fromCharCode(char ^ xor));
  }
  return resultList.join('');
}
```

自定义 base64 字母表（样例，必须用这张表反查）：

```text
_keyStr = "/128GhIoPQROSTeUbADfgHijKLM+n0pFWXY456xyzB7=39VaqrstJklmNuZvwcdEC";
```

自定义 base64 解码按 `_keyStr.indexOf(ch)` 取 6-bit 值，组装 8-bit 字节；随后调用 `decrypto(..., 15, 25)`，再去掉 5 位随机填充。原文据此把 29 帧密文还原为 `WMCTF{LOL_StR1ngs_1s_F@ke_BUT`。

## 变体与关联

- 其他“自定义 base64 + 异或/压缩”的流量解码：[[defense-forensics-cybergate-rat-traffic-rc4-zlib-custom-base64]]、[[defense-forensics-behinder-php-default-key-aes-ecb-traffic-decode]]、[[defense-forensics-custom-xor-gzip-php-webshell-traffic]]。
- JS 来源：本样例通过内存镜像关键词搜索恢复，方法见 [[defense-forensics-autopsy-unknown-memory-image-keyword-data-unit]]；其他来源包括前端 bundle、source map、浏览器缓存与 DevTools。
- 变体：标准字母表但打乱顺序、URL-safe 变种、Base64 外层再套 Base64、分隔符为多字节字符、进制大小写敏感；可用 CyberChef 的“From Base64（自定义字母表）+ XOR”组合快速验证。
- 若载荷为二进制帧或压缩帧，需先按扩展字段（RSV/opcode）与压缩算法（permessage-deflate）还原，再进入上述解码链。

## 检测与防御

- 取证/应急：检查 WebSocket 帧的可打印性、固定分隔符与随机填充特征；在内存或前端资源中搜索 `_keyStr`、`randomString`、`charCodeAt` 等特征快速定位编码实现。
- 防御视角：客户端自定义编码不是加密，不能替代 TLS；重要数据应使用 TLS 并配合服务端校验，避免把密钥/算法硬编码在前端。
- 检测：对 WebSocket 传输中出现的高熵可打印字符串、固定长度分帧、单字符/短帧高频发送建立规则；结合服务端日志与帧数量分析异常。
- 合规：仅在授权流量或脱敏数据上做解码分析，注意保护用户隐私。
