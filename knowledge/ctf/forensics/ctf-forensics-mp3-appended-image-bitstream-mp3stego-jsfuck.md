---
id: ctf-forensics-mp3-appended-image-bitstream-mp3stego-jsfuck
title: MP3 尾部附加两色图 + 像素位流还原 ZIP + MP3Stego 空口令 + ROT47 转 JSFuck
type: scenario
domain: ctf
path: ctf/forensics
technique: mp3-appended-image-bitstream-mp3stego-jsfuck
aliases:
- MP3Stego 空口令
- mp3 尾部附加图片
- 黑白图转 01 位流
- ROT47 JSFuck
- 音频隐写链
- mp3 隐写 zip 密码
tags:
- ctf
- forensics
- stego
- mp3
- mp3stego
- bitstream
- rot47
- jsfuck
- zip
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V771
  verified_at: '2026-11-14T17:31:01+08:00'
  notes: 已对照原文与图32-37核对：图32 hexdump 尾部含 89 50 4E 47；图33 两色图；图34 From Binary(Byte Length 8) 输出 PK 开头 zip 且含 47.txt；图35 MP3Stego Decode.exe -X 空口令（passphrase/confirm 均直接回车）后解码完成；图36 ROT47(47) 得 a=~[] JSFuck；图37 控制台执行弹 flag DASCTF{f8097257d699d7fdba7e97a15c4f94b4}。ZIP 密码 8750d5109208213f 来自原文正文（截图未直接显示）。dedup 候选（MP3 帧头 private_bit 隐写、两色图转二进制、WAV DeepSound）载体/工具不同，非同链；dup-scan 无 pair。未复跑；无 sources/source_url。
---

## 一句话结论

mp3 文件尾部附加了一张黑白两色图；把像素按阈值（≥128 为 0、否则为 1）转成位流、每 8 位一组还原出加密 ZIP，再用 MP3Stego 以空口令从 mp3 中提取 ZIP 密码，解压得到的文本先 ROT47 还原为 JSFuck，浏览器控制台执行即得 flag。

## 原理

- **尾部附加数据**：MP3 以帧为单位，文件尾（ID3v1/APE 标签之后）可附加任意字节；hexdump 可见帧数据中出现 PNG 魔数 `89 50 4E 47`，用 binwalk/foremost 或手工按偏移可切出图片。图片本身“看起来像二维码但不是”，因为它是两色位图编码的原始位流。
- **两色图 = 位流**：每个像素只有黑/白两种值，把白（≥128）记为 0、黑记为 1（或相反，按题目约定），按行优先顺序拼接，每 8 位转一个字节，得到的就是下一层文件（本例为 ZIP），注意可能需要尝试位序/阈值/反色。
- **MP3Stego**：MP3Stego 把数据隐藏在 MP3 编码的量化系数（inner loop）中；`Decode.exe -X cipher.mp3` 用口令提取隐藏信息到 `.pcm`/`.txt`。原文口令为空（直接回车），提取出一串 ASCII 密码 `8750d5109208213f`。
- **ROT47**：密文包含大量 `2]`、`Z`、`QQX` 等模式，是 ROT47 的典型字符分布；ROT47 对 ASCII 33–126 做自逆置换，解出的文本以 `a=~[];`、`(![]+"")[a]` 等开头，是 JSFuck。
- **JSFuck**：只用 `[]()!+` 六个字符构造任意 JS，常见于前端/CTF；把整段粘贴到浏览器控制台或 Node 执行，即运行其中编码的逻辑（通常是 `alert`/`console.log` flag）。

## 触发条件

- 附件为 MP3/音频文件，hexdump/binwalk 发现尾部附加图片或压缩包。
- 图片为两色（黑白）位图，尺寸较小、像素分布看似噪声，非常规二维码。
- MP3 中存在 MP3Stego 隐藏数据（可用 MP3Stego Decode 尝试空口令或题目提示口令）。
- 解压后的文本呈现 ROT47 字符特征，进一步还原为 JSFuck。

## 利用步骤

1. `hexdump -C cipher.mp3` 或 `binwalk cipher.mp3`，在尾部发现 PNG 魔数；提取图片（binwalk -e 或按偏移 dd）。
2. 用 OpenCV/PIL 读取灰度图，按阈值生成 0/1 串：

   ```python
   import cv2
   img = cv2.imread("appended.png", cv2.IMREAD_GRAYSCALE)
   data = ''
   for i in range(img.shape[0]):
       for j in range(img.shape[1]):
           data += '0' if img[i, j] >= 128 else '1'
   print(data)
   ```

3. 把位流按 8 位分组转字节（CyberChef `From Binary`，Byte Length=8、Delimiter=Space/None），保存为文件，确认 `PK\x03\x04` 头；若失败尝试反色/反向位序。
4. 用 MP3Stego 解码 mp3：

   ```text
   Decode.exe -X cipher.mp3
   Enter a passphrase:        # 直接回车（空口令）
   ```

   得到 ASCII 密码。
5. 用该密码解压第 3 步还原的 ZIP，得到文本 `47.txt`。
6. 对文本做 ROT47（CyberChef ROT47 Amount=47），得到 JSFuck；在浏览器控制台执行，读取弹窗/输出中的 flag。

## PoC

```bash
python3 - <<'PY'
import cv2  # 或 PIL
img = cv2.imread("appended.png", cv2.IMREAD_GRAYSCALE)
bits = ''.join('0' if px >= 128 else '1' for row in img for px in row)
open("bits.txt", "w").write(bits)
PY
# CyberChef: From Binary(8) -> 保存为 .zip
Decode.exe -X cipher.mp3     # 空口令
# 解压 zip 得 47.txt，CyberChef ROT47(47) 得 JSFuck，控制台执行
```

原文实测：黑白图转位流得到 ZIP，MP3Stego 空口令输出 `8750d5109208213f`，解压后 ROT47 得 JSFuck，控制台执行得到 flag。

## 变体与关联

- 变体：两色图也可能是二维码/条形码；先尝试常规解码，再尝试位流；位流方向、位序（MSB/LSB）、颜色映射都可能需要枚举。
- 变体：MP3Stego 口令也可来自 MP3 元数据、图片 EXIF、题目提示；版本差异见输出中的 MP3StegoEncoder 1.1.19。
- 关联：[[ctf-forensics-two-tone-gray-128-129-binary]]（两色图转二进制）、[[ctf-forensics-deepsound-audio-stego-extract]]（WAV 音频隐写）、[[web-nodejs-eval-jsfuck-char-whitelist-rce]]（JSFuck 作为执行载荷）。

## 检测与防御

- CTF 识别：文件尾附加数据、两色小图、MP3Stego/DeepSound 工具特征、ROT47 字符分布、JSFuck 六字符集。
- 防御（数据卫生）：上传/分发媒体文件时剥离尾部附加数据与元数据；对音频重新编码可破坏 MP3Stego 隐藏位；邮件/网关可检测尾随文件。
- 防御：不要把敏感信息放在可公开分发的音频/图片中，隐写不等于加密。
