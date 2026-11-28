---
id: code-analysis-reverse-unpacking-modified-upx-pinfo-elf-header-repair
title: 改版 UPX 手工修复：三处 magic + 尾部后缀 + p_info 尺寸 + 压缩数据 ELF 头，恢复后 upx -d 脱壳
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: modified-upx-magic-pinfo-elf-header-repair
aliases:
- 改版 UPX 修复
- UPX magic 三处
- p_info file_size block_size 修复
- p_filesize p_blocksize
- ELF 头还原
- d0g3d0g3 后缀
- upx -d 报错修复
tags:
- reverse
- unpacking
- upx
- elf
- header-repair
- anti-unpacking
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T13:10:12+08:00'
  notes: 已对照原文10065 crackme 一节与 img/13-18 核对：三处 UPX magic 被改（img/13/14 显示 55 50 58 21 位置）、尾部附加 d0g3d0g3（img/14）、p_info 的 file_size/block_size 被抹零而 p_filesize/p_blocksize 保留（img/15/17，值 7C8A0400）、压缩数据起始 ELF 头 7F 45 4C 46 被删需还原（img/16），修复后 upx -d 成功，与文章一致。dedup 与 section-name-restore、unicorn-stub-emulation、upx-magic-rc4 卡均 related，修复点不同非同链；dup-scan 未涉及。CTF 题无版本/CVE。未验证点：样本不在手，未实际跑 upx -d。
---

## 一句话结论

改版 UPX 壳会同时破坏多处结构：UPX magic 被替换、文件尾部附加垃圾后缀、p_info 的 file_size/block_size 被清零、压缩数据开头的 ELF 头被抹掉；用十六进制编辑器逐项还原（magic 三处、删后缀、从 p_filesize/p_blocksize 回填 p_info、恢复 `7F 45 4C 46`）后即可直接用 `upx -d` 脱壳，无需手工仿真 stub。

## 原理

- 标准 UPX 文件在头部含 `UPX!`（十六进制 `55 50 58 21`）magic，并在 p_info 结构中记录解压后大小等信息；`upx -d` 会校验 magic、p_info 与压缩数据块的 ELF 头是否一致。
- 改版壳的常见篡改点：
  - 把文件内三处 `UPX!` magic 改成其他字节；
  - 在文件尾部追加固定字符串（示例 `d0g3d0g3`），干扰按文件长度/尾部结构的解析；
  - 把 p_info 里的 `file_size`、`block_size` 字段抹成 0，但保留原始的 `p_filesize`、`p_blocksize`；
  - 抹掉压缩数据起始处的 ELF 文件头。
- 修复顺序即按上述点还原：hex 搜索并恢复三处 magic → 删除尾部后缀 → 按 UPX 头结构定位 p_info，把 `p_filesize`/`p_blocksize` 复制到 `file_size`/`block_size` → 在 p_info 指定的压缩数据偏移处恢复 `7F 45 4C 46`（ELF 魔数）及必要头部字节。
- 为什么成立：`upx -d` 的失败点就是这些校验；只要结构字段与真实数据一致，官方解压器即可完成 NRV/LZMA 解压，避免手工 Unicorn/调试器 dump stub。

## 触发条件

- 文件为 ELF/PE UPX 变体，`upx -d` 报 magic、p_info 或 ELF header 相关错误；
- 能在十六进制视图中定位 UPX 头和 p_info/p_filesize 字段；
- 尾部附加数据可识别并安全删除。

## 利用步骤

1. 用 `file`/`strings`/`hexdump` 确认 UPX 特征与异常（三处 magic 是否有被替换、尾部垃圾）。
2. 在 hex 编辑器中搜索 `55 50 58 21`，把被篡改的三处 magic 全部恢复。
3. 定位文件尾部附加字符串（示例 `d0g3d0g3`），按其长度截断文件。
4. 依据 UPX 头布局找到 p_info 的 `file_size`/`block_size` 与 `p_filesize`/`p_blocksize`，把后者复制到前者。
5. 在压缩数据起始处恢复 `7F 45 4C 46`（必要时补齐被抹掉的 ELF 头字段）。
6. 运行 `upx -d <file> -o <out>`，成功解压后继续逆向。

## PoC

无通用一键脚本；按样本偏移做结构修复，示例骨架：

```python
data = bytearray(open("packed", "rb").read())
# 1) 恢复所有 UPX! magic（示例三处）
for off in upx_magic_offsets:
    data[off:off+4] = b"UPX!"
# 2) 去除尾部后缀
suffix = b"d0g3d0g3"
if data.endswith(suffix):
    data = data[:-len(suffix)]
# 3) p_info.file_size <- p_filesize, p_info.block_size <- p_blocksize
data[p_info_file_size_off:p_info_file_size_off+4] = data[p_filesize_off:p_filesize_off+4]
data[p_info_block_size_off:p_info_block_size_off+4] = data[p_blocksize_off:p_blocksize_off+4]
# 4) 恢复压缩数据 ELF 头
data[payload_off:payload_off+4] = b"\x7fELF"
open("fixed", "wb").write(data)
```

## 变体与关联

- 若 p_info 损坏到无法回填或 magic 位置不确定，可用 Unicorn 仿真 UPX stub 直接 dump（见 code-analysis-reverse-unpacking-modified-upx-unicorn-stub-emulation）。
- 另一类改版 UPX 在加密算法上做手脚（如 RC4+加法收尾），需先修壳再逆算法（见 ctf-reverse-upx-magic-rc4-addition-decrypt）。
- 该修复思路同样适用于 IoT 恶意样本中常见的 UPX 反脱壳篡改。

## 检测与防御

- 分析侧：`upx -d` 报错时按 magic/p_info/ELF header 三处逐项核对；保留原始样本与修复过程的哈希记录。
- 防护/检测侧：单凭 UPX magic 识别 Packers 会漏报改版壳，应结合节表异常、入口点、尾部附加数据与熵值综合判断。
