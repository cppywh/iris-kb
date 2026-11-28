---
id: ctf-reverse-autojs-encrypted-main-js-aes-key-iv-derived
title: AutoJS APK 加密 main.js 解密：AES key 由应用元数据 MD5 派生，IV 复用 buildID+name 的 MD5 十六进制串前 16 个字符
type: scenario
domain: ctf
path: ctf/reverse
technique: autojs-script-encryption-aes-key-iv-derived
aliases:
- AutoJS main.js 解密
- autojs 脚本加密
- ScriptEncryption initFingerprint
- m_key m_initVector
- assets main.js 解密
- Android JS 脚本解密
tags:
- ctf
- reverse
- android
- apk
- autojs
- aes
- key-derivation
- jeb
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T13:10:09+08:00'
  notes: 已对照原文10065 crackme 一节与 img/10/11/12 核对：ScriptEncryption.decrypt 用 m_key/m_initVector，Cipher 为 AES/CBC/PKCS7Padding（img/10/11 反编译代码明确写 PKCS7Padding）；initFingerprint 按 packageName+versionName+mainScriptFile+versionCode 取 MD5 作 key、buildInfo.buildId+name 取 MD5 后 substring(0,16) 作 IV（img/11），用其加密常量明文得到 m_key（文章数值 66edb5... 与 IV de4fcdd68dcdc81a 一致）；加密 main.js 前多 8 字节需删除后 AES 解密（img/12 CyberChef 输出与原文 JS 一致）。修正两处：PKCS5Padding→PKCS7Padding；IV 由『MD5 前 16 字节』改为『MD5 十六进制串前 16 个字符』（substring(0,16) 作用于 hex 串）。dedup 与 mobile-android-aes-random-key-hook-fixed-iv-decrypt、assets js aes key 枚举等卡 related，非同链；dup-scan 未涉及。CTF 题无版本/CVE。未验证点：未实际解密样本。
---

## 一句话结论

AutoJS 打包的 APK 会把 `assets/main.js` 等脚本用 AES/CBC/PKCS7 加密，密钥由 `md5(packageName + versionName + mainScriptFile + versionCode)` 作为 AES key 加密固定明文得到、IV 为 `md5(buildID + name)` 十六进制串的前 16 个字符；这些元数据都能从 APK/config 中直接读取，因此无需 Hook 即可离线算出 key/IV 并解密脚本。

## 原理

- AutoJS 引擎类 `com.stardust.autojs.engine.encryption.ScriptEncryption` 的 `decrypt(byte[] cipherText, int start, int end)` 使用成员 `this.m_key` 与 `this.m_initVector`，算法为 `AES/CBC/PKCS7Padding`。
- `initFingerprint(ProjectConfig)` 负责派生这两个值：
  - 先拼 `packageName + versionName + mainScriptFile + versionCode`，取 `MD5` 作为**加密密钥**；
  - 再拼 `buildInfo.buildId + name`，取 `MD5` 后 `substring(0, 16)` 作为 **IV**；
  - 用上述 key/IV 对常量明文（示例 `"seBmfdYSRu2ysWEl"`）做 AES 加密，结果存入 `this.m_key`；同一 IV 也用于脚本本身的加密。
- 加密后的 `main.js` 比正常 JS 多出 8 字节文件头，解密前需先删除这 8 字节，再用算出的 `m_key`/IV 做 AES-CBC 解密，得到 JS 源码。
- 为什么成立：密钥材料全部来自 APK 内固定的应用元数据（包名、版本名、入口脚本名、版本号、buildID、应用名），解密逻辑不依赖设备或运行时随机数；AES key 的封装只是多一层确定性派生，逆向该派生函数即可复现。

## 触发条件

- 目标 APK 由 AutoJS 打包且脚本被加密，`assets` 下存在加密的 `main.js`；
- 能从 `AndroidManifest.xml`/config JSON 读取 packageName、versionName、mainScriptFile、versionCode、buildID、name 等元数据；
- 已通过 JEB/jadx 定位 `ScriptEncryption` 的派生逻辑。

## 利用步骤

1. 反编译 APK，定位 `com.stardust.autojs.engine.encryption.ScriptEncryption`，确认 `initFingerprint` 的字段拼接顺序与常量明文。
2. 从 manifest/config 取元数据，计算：
   - `keySeed = MD5(packageName + versionName + mainScriptFile + versionCode)`
   - `IV = MD5(buildID + name)` 十六进制串取前 16 个字符
3. 用 keySeed/IV 对常量明文做 AES-CBC 加密，得到脚本解密 key（m_key）。
4. 取出 `assets/main.js` 密文，去掉前 8 字节头，用 m_key/IV 做 AES-CBC 解密，得到 JS 源码并继续分析。
5. 若脚本仍做二次校验（如调用 ELF 校验），继续逆向原生库。

## PoC

示例（CyberChef AES Decrypt 或 Python 等价）：

```
Key    = 66edb59ca4783d9f32234e78e33c3f8b3ea71208f25b50dc2923d58c1dd3b527  (hex)
IV     = de4fcdd68dcdc81a  (utf8)
Mode   = CBC
Input  = main.js 去掉前 8 字节后的密文
```

Python 派生示例：

```python
import hashlib
from Crypto.Cipher import AES

pkg, ver, script, code = "com.telegram.messenger", "1.0.0", "main.js", "1"
build_id, name = "E668665F-8crackme", "crackme"
key_seed = hashlib.md5((pkg+ver+script+code).encode()).digest()
iv = hashlib.md5((build_id+name).encode()).hexdigest()[:16].encode()
m_key = AES.new(key_seed, AES.MODE_CBC, iv).encrypt(
    b"seBmfdYSRu2ysWEl".ljust(16, b"\x00"))  # 常量明文按实际长度补位
js = AES.new(m_key, AES.MODE_CBC, iv).decrypt(enc_main_js[8:])
```

## 变体与关联

- 不同 AutoJS 版本的常量明文、字段拼接顺序可能不同，需以目标 `ScriptEncryption` 反编译结果为准。
- 若加密脚本为 dex/so 场景，可参考 ctf-reverse-android-* 系列卡（native 段加密、JNI 校验等）。
- 该派生同样是"硬编码/可推导密钥"问题：真实防护应在密钥中混入设备特定秘密，而非仅用公开元数据。

## 检测与防御

- 防护方：脚本加密密钥应绑定设备/服务端 secret，或使用白盒/代码虚拟化；避免仅用包名版本等公开字段派生。
- 检测（分析侧）：APK 内 `assets` 出现高熵 `.js`、`ScriptEncryption` 类、8 字节脚本头特征；静态搜索 MD5+AES 派生链。
