---
id: code-analysis-reverse-windows-cobaltstrike-beacon-c2profile-settings-tlv-parse
title: CobaltStrike Beacon C2Profile settings 逆向：Controller 端 index/type/size TLV 经 0x2E XOR 补丁进 beacon.dll，Beacon 在 DLL_PROCESS_ATTACH 解析为 16 字节槽位表
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cobaltstrike-beacon-c2profile-settings-tlv-parse
aliases:
- CS C2Profile 解析
- Beacon settings 结构
- beacon.dll 配置块解密
- AAAABBBBCCCCDDDD 特征
- 0x2E 异或配置
- ParseProfile 逆向
- GetProfileShortValue
tags:
- windows
- cobalt-strike
- beacon
- c2profile
- reverse-engineering
- config-extraction
- tlv
- xor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V849
  verified_at: '2026-11-16T06:51:47+08:00'
  notes: 已对照 10233 原文全文与 26 张图片逐项核对：img 01 exportBeaconStage 的 settings 调用序列、img 05 addShort/addInt/addData 写入 index+type(1/2/3)+size+data、TYPE_SHORT=1/TYPE_INT=2/TYPE_PTR=3、addString 调 addData、toPatch(4096)、beacon_obfuscate ^46(0x2E)、搜索 AAAABBBBCCCCDDDDEEEEFFFF 替换，均与卡片一致；Beacon 端 img 11 DllMain fdwReason==1→ParseProfile/4→ParseAndExecute、img 12 malloc(0x800)+memset+4096 字节 ^0x2E+SetProfileTable、img 04 解析循环 16*index 写 type 并 switch 分支、img 19 GetProfileShortValue ntohs+游标/剩余量、img 23 GetProfilePtrValue 越界检查、img 24/26 槽位 type/data 布局，均一致；解析末尾 memset 抹零亦与原文一致。PoC 脚本按大端短整型解析 TLV 与 ntohs 语义相符。原文未标注 CS 版本，affected_versions 留空正确。dedup 报告 duplicate 为自身自匹配，最近候选为 CS 内存/流量检测与 stage 混淆卡，机制不同；关联卡 pentest-c2-c2profile-settings-structure-rewrite-beaconeye-bypass、defense-detection-cobaltstrike-checksum8-ja3-beacon-config-extract 均存在；dup-scan.json 无涉及本篇 pair。
---

## 一句话结论

CobaltStrike 在生成 stage 时把 C2Profile 配置序列化成 `[index:short][type:short][size:short][data]` 的 TLV 流，补齐到 4096 字节后逐字节 XOR 0x2E，再按 `AAAABBBBCCCCDDDDEEEEFFFF` 标记替换进 beacon.dll；Beacon 运行时在 `DllMain` 的 `fdwReason==1`（DLL_PROCESS_ATTACH）分支将这块数据 XOR 还原并解析，按 `index*16` 写入 16 字节一项的槽位表（前 8 字节 type、后 8 字节 data 或指针）。据此可以在不运行 CS 客户端的情况下从样本中定位、解密并解析出 sleep/jitter/port/URI 等配置。

## 原理

- **Controller 端序列化**：`beacon/BeaconPayload.java` 的 `exportBeaconStage` 用 `Settings` 构建配置。`addShort(index,val)` 依次写入 `short index`、`short 1`、`short 2`、`short val`；`addInt(index,val)` 写入 `short index`、`short 2`、`short 4`、`int val`；`addData(index,bytes,len)` 写入 `short index`、`short 3`、`short len`、`bytes`；`addString` 只是把字符串转字节后调用 `addData`。类型常量：`TYPE_SHORT=1`、`TYPE_INT=2`、`TYPE_PTR=3`。
- **补丁与混淆**：`toPatch()` 把 TLV 流补到 4096 字节；`beacon_obfuscate()` 对每个字节做 `^ 46`（0x2E）；`exportBeaconStage` 在 beacon 字节中搜索 16 字节标记 `AAAABBBBCCCCDDDDEEEEFFFF`，用混淆后的 settings 原地替换。
- **Beacon 端解析**：beacon.dll 的 `DllMain(hinstDLL, 1, lpvReserved)` 进入 `ParseProfile`：`malloc(0x800)` 并清零，准备一块 4096 字节的 `aaaabbbbccccdddd` 数组逐字节 `^ 0x2E`，调用 `SetProfileTable(ProfileStruct, buf, 4096)` 把配置地址与大小各存两份（结构体 +0/+8 与 +16/+20）。
- **读函数**：`GetProfileShortValue` 先检查剩余 size 是否小于 2，不足则返回 0 让外层循环结束；否则对当前位置 `ntohs` 取 big-endian short，游标 +2、剩余 -2。依次读出 index、type、size。
- **落槽规则**：`slot = 16 * index`，把 `type` 写到 `slot+0`；按 type 分支：short 把值写到 `slot+8`（2 字节），int 写到 `slot+8`（4 字节），ptr 先 `malloc(size)` 把指针写到 `slot+8`，再经 `GetProfilePtrValue` 做越界检查并返回数据地址，`memmove` 拷贝，最后把原配置区清零。
- **运行时布局**：槽位固定 16 字节，type 占前 8 字节（实际只写 2 字节，其余为 0），data 或指针占后 8 字节；字符串/公钥等 Ptr 类型的数据在堆上另存。这个固定布局也是 BeaconEye 等 YARA 内存检测规则的锚点。
- **为什么有用**：掌握了“标记 → 0x2E XOR → TLV → index*16 槽位”的完整流水线，就能从任意 beacon.dll/stage 中解出配置（不依赖 TeamServer），也能定位解析函数做二次开发或改写配置以规避内存检测。

## 触发条件

- 拿到 CobaltStrike 生成的 beacon.dll、stage 或包含该配置块的样本。
- 样本未被深度定制（标记字符串仍在，settings 长度 4096，XOR key 未改）。
- 需要离线解析配置、做检测规则或二次开发；具备基础逆向/脚本能力。

## 利用步骤

1. 在样本中搜索 `AAAABBBBCCCCDDDDEEEEFFFF`；命中处即是被 patch 的 settings 块（4096 字节）。
2. 对该 4096 字节逐字节 XOR 0x2E，得到 TLV 流。
3. 按 big-endian 依次读取 `index(2)`、`type(2)`、`size(2)`，再根据 type 读取 2/4/`size` 字节数据；index 小于 128（Controller 侧 `AssertUtils.TestRange` 限制 0–128）。
4. 将 index 与已知配置项对应（如代码中可见 1、2 为 short，3、4 为 int 承载 sleep 等，5 为 jitter，7 为 256 字节公钥，8 为 256 字节串，67–70、14、26–31、37–39 等为其他 profile 字段），输出可读配置。
5. 动态验证：在 Beacon 的 `DllMain` 下断，`fdwReason==1` 时跟进 `ParseProfile`，在 `SetProfileTable` 后 dump `malloc` 的 0x800 内存，可看到按 `index*16` 排列的 type/data 槽位。

## PoC

```python
import struct
blob = open('beacon_settings.bin','rb').read()   # 从 marker 处取 4096 字节
plain = bytes(b ^ 0x2E for b in blob)
off = 0
items = {}
while off + 6 <= len(plain):
    idx = struct.unpack('>H', plain[off:off+2])[0]; off += 2
    typ = struct.unpack('>H', plain[off:off+2])[0]; off += 2
    size = struct.unpack('>H', plain[off:off+2])[0]; off += 2
    if typ == 1:
        val = struct.unpack('>H', plain[off:off+2])[0]; off += 2
    elif typ == 2:
        val = struct.unpack('>I', plain[off:off+4])[0]; off += 4
    elif typ == 3:
        val = plain[off:off+size]; off += size
    else:
        break
    items[idx] = (typ, val)
print(items)
```

运行时结构（解析后）：

```text
槽位 = 16 * index
+0x0: type（8 字节，实际写 2 字节）
+0x8: data（short/int）或 ptr（指向堆上数据）
```

## 变体与关联

- 关联：[[pentest-c2-c2profile-settings-structure-rewrite-beaconeye-bypass]]（基于同一运行时 16 字节槽位结构，改写填充/格式绕过 BeaconEye 的 YARA 内存检测）；[[defense-detection-cobaltstrike-checksum8-ja3-beacon-config-extract]]（流量侧用 1768.py 提取 stager/Beacon 配置）。
- 变体：自定义 Profile 可修改标记字符串、XOR key、序列化顺序或槽位布局，此时需按修改后的解析逻辑重新定位；不同 CS 版本的解析函数偏移会变化，按特征字符串/调用关系重新定位。
- 边界：只有拿到未加密的 beacon.dll/stage（或能从内存 dump）才能离线解析；若配置已按自定义格式重写，本卡的 TLV 假设不成立。

## 检测与防御

- 检测：样本中搜索 `AAAABBBBCCCCDDDDEEEEFFFF` 与 0x2E XOR 特征；内存侧匹配 `index*16` 槽位的 type 分布（BeaconEye 类规则）；结合配置提取工具（1768.py、EvilEye 等）做语义校验。
- 防御：以行为链（反射加载、私有可执行内存、心跳）与网络侧特征为主，不依赖单一配置结构；对 C2Profile 结构与解析函数做多规则、多时机扫描。
- 红队注意：改写 settings 结构或解析逻辑后需回归 sleep/jitter/publickey/URI 等功能，并交叉验证检测效果。
