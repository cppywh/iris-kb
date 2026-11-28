---
id: code-analysis-reverse-obfuscation-aes-cbc-sha256-concat-sign-request-forge
title: 前端短信接口加密逆向：bizData AES-CBC ZeroPadding 随机密钥 + SHA256(encryptKey+signMethod+timestamp+bizData+salt) 签名复现
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: frontend-js-crypto-signature-reverse
aliases:
- bizData 解密
- 前端加密接口逆向
- AES-CBC ZeroPadding 请求伪造
- SHA256 拼接签名复现
- encryptKey signature salt
tags:
- javascript
- reverse
- frontend-encryption
- aes
- sha256
- signature
- request-forge
- devtools
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V846
  verified_at: '2026-11-16T05:01:51+08:00'
  notes: 已对照原文与14张图逐张核对（图01/02/04-15，原文无03）：5参数结构、拦截器 r={encryptKey,signMethod,timestamp,bizData,salt:jsyhwx}、a+=r[e]、s=SHA256(a)、() 随机16位hex密钥+固定IV 1234567812345678+CBC+ZeroPadding+base64 均与截图一致；独立复算验证：用卡内 KEY 591f56c7b5820888/IV 解密原文 bizData 得 {"MobilePhone":"18888888888","BankId":"9999","LoginType":"W"}，用 encryptKey+sha256+timestamp+bizData+jsyhwx 拼接算 SHA256 与原文 778c49f6...da3baecc 一致（注意 bizData 中为字母 O 非数字0）。medium/confidence medium 保留：原文未展示改包重签后的成功响应。dedup 中唯一 duplicate 为卡自身（exact）；其余 top 候选（0.88-0.92）为固定key/ZeroPadding/token派生密钥等不同链。图片实为14张，cards.json notes 写15张系笔误，不影响卡片内容
---

## 一句话结论

对请求体全部加密的接口，在 DevTools 全局搜索主密文字段名即可定位加密函数，断点读取 `bizData` 的 AES-CBC ZeroPadding 密钥与固定 IV；签名参数则按 `SHA256(encryptKey+signMethod+timestamp+bizData+salt)` 的固定拼接顺序复现，之后即可离线解密、改写明文并重新加密/签名，构造任意合法请求。

## 原理

- **密文参数结构**：请求体 `{bizData, encryptKey, timestamp, signature, Key}`。`bizData` 是主要业务明文的密文；`encryptKey` 是参与签名的随机串；`timestamp` 毫秒时间戳；`signature` 为签名；`Key` 是 AES 密钥经站点公钥（如 RSA）加密后的值。
- **加密函数**：axios 请求拦截器中 `n = $e(_(e.data))` 生成 `bizData`。`$e(e)` 内：
  ```js
  Te = Ie.a.AES; Pe = Ie.a.mode; Me = Ie.a.enc;
  Be = Ie.a.enc.Utf8.parse('1234567812345678');   // 固定 IV
  function $e(e){
    if (!e) return '';
    if ('object' === typeof e) e = JSON.stringify(e);
    var t = De();                                 // 每次请求随机 16 位十六进制密钥
    $e.key = t;
    t = Ie.a.enc.Utf8.parse(t);
    e = Ie.a.enc.Utf8.parse(e);
    return Te.encrypt(e, t, { iv: Be, mode: Pe.CBC, padding: Ie.a.pad.ZeroPadding }).toString();
  }
  ```
  `De()` 从 `0123456789abcdef` 中随机取 16 个字符作为本次请求的 AES 密钥；输出为 base64 密文。由于密钥每次请求随机，无法静态还原某一抓包的明文，必须在断点处读出该次请求的 `$e.key`（截图值如 `591f56c7b5820888`）。
- **签名函数**：同一拦截器构造
  ```js
  i = De();
  r = { encryptKey: i, signMethod: 'sha256', timestamp: t, bizData: n, salt: 'jsyhwx' };
  a = '';
  w()(r).forEach(function(e){ a += r[e]; });
  s = Ee.SHA256(a).toString();
  ```
  即按对象键顺序把 `encryptKey + signMethod + timestamp + bizData + salt` 直接拼接后取 SHA256 十六进制，`salt` 硬编码为 `jsyhwx`；随后 `signature = s`。改包时报 `validation.request.decrypt.error` 就是签名/密文不匹配。
- **Key 字段**：`e.data.Key = ke.encrypt(o)`，其中 `o = $e.key` 是本次 AES 密钥，`ke` 为站点公钥加密器（通常 RSA），服务端解密得到 AES 密钥后解密 `bizData`，并用 `encryptKey` 等字段重算签名校验。
- **复现要点**：AES 必须用 CBC + ZeroPadding（零字节补齐、无需额外块）而不是 PKCS#7；IV 固定 16 字节字符串；签名拼接顺序与盐值必须与 JS 完全一致。

## 触发条件

- 目标 Web/移动端前端把业务参数整体 AES 加密并附带时间戳+签名，且前端 JS 未做重度混淆（可全局搜索字段名定位）。
- 攻击者可访问注册/短信/登录等接口并发起可控请求。
- 需要构造任意合法请求时应能获取同站公钥（JS 中内置）用于加密 AES 密钥。

## 利用步骤

1. 抓取目标接口（如发送短信验证码）请求，记录 5 个参数与响应。
2. DevTools → Sources 全局搜索 `bizData`，定位拦截器/加密函数，在 `n = $e(...)`、`s = SHA256(a)` 处下断点。
3. 触发请求，断点读取明文 `e.data`、AES 密钥 `$e.key`、IV 常量与签名拼接串 `a`。
4. 用 AES-CBC-ZeroPadding（密钥=断点读到的 16 位串，IV=`1234567812345678`，base64）解密 `bizData`。
5. 修改明文后按同一算法重新加密；按 `encryptKey+signMethod+timestamp+bizData+salt` 顺序拼接后 SHA256 生成新 signature；按站点公钥加密新 AES 密钥填 `Key`。
6. 重放请求验证；原文用在线 SHA256 工具核对拼接串与浏览器结果一致。

## PoC

原文解密参数（在线 AES 工具）：模式 CBC、填充 zeropadding、128 位、密码 `591f56c7b5820888`、偏移 `1234567812345678`、utf8、输出 base64：

```text
bizData: sUk9gp7xNpki3cTrVRcfWQd18BGYeIzWZW+XgZMsRphjVvxSGhtszYNftYjoInf318C7lrElVjAj9Zp58sdjrg==
明文: {"MobilePhone":"18888888888","BankId":"9999","LoginType":"W"}
```

签名复现（Python 等价）：

```python
import hashlib, base64
from Crypto.Cipher import AES

KEY = b'591f56c7b5820888'          # 断点读到的本次随机密钥
IV  = b'1234567812345678'
plain = b'{"MobilePhone":"13800000000","BankId":"9999","LoginType":"W"}'
pad = plain + b'\x00' * ((16 - len(plain) % 16) % 16)
biz = base64.b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad)).decode()
encrypt_key = '6db6d75a830bc2ee'
timestamp = '1643164720000'
a = encrypt_key + 'sha256' + timestamp + biz + 'jsyhwx'
sig = hashlib.sha256(a.encode()).hexdigest()
print(biz, sig)
```

## 变体与关联

- AES 参数还原、ZeroPadding 细节与固定 key/iv 请求伪造见 [[code-analysis-reverse-obfuscation-js-aes-parameter-restore]]、[[code-analysis-reverse-obfuscation-aes-cbc-encryptcode-request-forge]]、[[code-analysis-reverse-obfuscation-js-aes-zeropadding-authorization-key]]。
- 响应/请求整体加密且参数名搜索失效时改用 XHR/fetch 断点定位，见 [[code-analysis-reverse-frontend-request-response-encryption-automation]]；JS 签名函数直接执行复现见签名类卡片（如 [[code-analysis-reverse-obfuscation-baidu-translate-v2transapi-sign-restore]]）。
- 本条增量：**每次请求随机 AES 密钥**藏在 `Key`（公钥加密）字段，必须断点取密钥；签名是按对象键序直接拼接五段后 SHA256，盐值硬编码。

## 检测与防御

- 前端加密只提高测试成本，不能作为安全边界；服务端必须做参数语义校验与业务风控（短信频控、手机号归属校验）。
- 签名改为 HMAC + 服务端密钥，密钥不下发前端；避免盐值硬编码在 JS。
- 检测：短时间内大量注册/短信接口请求、时间戳重复或偏移、`bizData` 长度异常、来源无真实前端行为特征。
