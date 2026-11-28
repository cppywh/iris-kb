---
id: tools-burp-segmented-md5-des-rsa-encryptdata-java-extension
title: 三段式分段混合加密（MD5 校验段+DES-ECB 密文段+RSA 包裹密钥段，0x1d 分隔）逆向与自研 Burp 扩展透明加解密
type: scenario
domain: tools
path: tools/burp
technique: segmented-md5-des-rsa-encryptdata-burp-transparent
aliases:
- encryptData 分段加密
- MD5+DES+RSA 三段密文
- splitStr 0x1d 分隔
- pten ptde 逆向
- IMessageEditorTab 参数明文
- 自研 Burp 加解密插件
- 微信 H5 密文改包
tags:
- burp
- java-extension
- encryption
- des
- rsa
- md5
- imessageeditortab
- h5
- wechat
- js-reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V753
  verified_at: '2026-11-14T12:33:59+08:00'
  notes: 已对照原文与61张图逐图核对：图23/27确认 pten 返回 MD5+splitStr+DES+RSA(splitStr=String.fromCharCode(29)，图28/30)，图32/36在线DES/ECB/pkcs7解出明文；图37/39确认插件方法名 CBC 但前端为 ECB、请求按 md5+splitStr+des+splitStr+rsa 重封包，图45-48确认 IMessageEditorTab 参数明文页签与响应 bodyOffset 正则展示，图55确认 rsa/联动Xray 开关。修正：将“DES密钥硬编码在JS defaultKey”改为按图21/27/34 的服务端 codeKey→sessionStorage（会话内固定、插件硬编码复用）。未验证点：未编译运行插件、未实测目标；与 mitmproxy/SM2 等国密卡为不同链。
---

## 一句话结论

当 H5/公众号把整个请求体换成 `encryptData` 字段，且密文是「`MD5(明文+DES密钥)` + `0x1d` + `DES-ECB/Pkcs7(明文, DES密钥)` + `0x1d` + `RSA(DES密钥)`」三段拼接时，在 JS 调试器中还原 `pten/ptde` 与 `splitStr = String.fromCharCode(29)` 后，用自研 Burp 扩展按分隔符拆段：解中间 DES 段得到明文供改包与展示，发送前按同一公式重算 MD5、重新 DES 加密并复用固定 RSA 段重新封包，服务端的完整性校验与解密流程照常通过；响应方向直接用同一 DES 密钥解密展示。

## 原理

- **三段式设计意图**：服务端按 `splitStr` 把密文拆成三段分别处理——第一段 `MD5(明文 + DES密钥)` 校验完整性（防篡改），第二段是 `DES(明文, 密钥)` 提供机密性，第三段是 `RSA(密钥)` 让服务端安全拿到 DES 密钥。分隔符取 `String.fromCharCode(29)`（即 `\u001d`，GS 控制字符），因为十六进制密文只含 `[0-9a-f]`，控制字符不会与密文冲突，可安全作为分段标记。
- **为什么可复刻**：三段所需材料全部在客户端。DES 密钥由前端 `defaultKey` 变量持有（截图显示本例取自服务端响应下发的 `codeKey` 并存入 `sessionStorage`，同一会话内固定，插件中直接硬编码复用），RSA 只加密这个密钥，因此第三段 `n` 在该会话内是一个**固定值**，攻击者无需接触 RSA 私钥，原样复用即可；第一段 MD5 的盐就是 DES 密钥本身，客户端能算，攻击者也能算。加密层只是提高分析成本，不构成信任边界。
- **逆向路径**：JS 中搜索密文字段名 `encryptData`，格式化压缩代码后对加密函数下断点，单步步入 `pten`，可看到 `setMD5(JSON.stringify(参数) + e)`、`setDES(JSON.stringify(参数), e)`、`setRSA(e)` 三个调用（`e` 即 `defaultKey`），返回值为 `i + splitStr + r + splitStr + n`。`setDES` 使用 `CryptoJS.DES.encrypt`，`mode: CryptoJS.mode.ECB`、`padding: CryptoJS.pad.Pkcs7`，输出 hex；`ptde(ciphertext, key)` 对响应直接做 DES 解密。
- **模式命名陷阱**：文章插件封装的工具方法名写作 `DES_CBC_Decrypt/DES_CBC_Encrypt`，但前端 JS 明确是 ECB 且用在线 DES/ECB/pkcs7 工具能直接解出明文；实现时应以 JS 与真实密文验证结果为准，不要被方法名误导。
- **Burp 扩展的透明化机制**：
  - 请求方向：从 JSON 参数 `encryptData` 中取出密文，按 `\u001d` 拆段或用正则提取中间段，DES 解密得到明文 JSON；插件把 Repeater 中的明文请求在**发送前**按公式重加密（`md5 = MD5(明文+key).toLowerCase()`，`desstr = DES-ECB/Pkcs7(明文,key)` hex，`data = md5 + \u001d + desstr + \u001d + rsa`，body 重构为 `{"encryptData":"..."}`），服务端看到的是合法密文。
  - 展示方向：用 `IMessageEditorTab` 增加「参数明文」页签，`isEnabled` 判断请求是否含 `encryptData`；请求侧拼回 header+解密后的明文，响应侧用 `analyzeResponse().getBodyOffset()` 取 body，再用正则 `encryptData":"(.*?)"` 取密文解密并替换展示。该页签只影响显示，不改客户端实际收到的密文。
  - 动态密钥：DES 密钥或 RSA 段每次变化时，可在插件界面加 `JTextField` 输入框，运行时把值写入扩展静态变量后再加解密。
- **为什么改密文会失败**：任意改动密文字符后服务端拆段解密失败（如返回「报文解密失败」）；直接发明文会把明文当作密文去解密同样失败。因此必须复刻整条加密链，而不仅是解密查看。

## 触发条件

- 请求/响应 body 为 `{"encryptData":"..."}` 形式，且响应同样是 `encryptData` 密文。
- 前端 JS 可获取且加解密逻辑在 JS 层（webpack/CryptoJS 常见），未被完全虚拟化或下沉到原生/WASM。
- DES 密钥或 RSA 段可从前端获取/固定复用；服务端只校验客户端生成的密文与 MD5，不绑定服务端一次性挑战。
- 页面可能带有浏览器限制（如仅允许微信内置浏览器访问），需能修改 User-Agent 或用代理访问。

## 利用步骤

1. 抓包确认请求/响应均为密文，记录 `encryptData` 字段；改动一个密文字符重放，观察服务端解密失败；直接发明文，观察被当密文处理。
2. 若页面限制微信浏览器，先把浏览器或代理的 User-Agent 改为微信/手机 UA，使页面正常加载并产生流量。
3. 在 Sources 中搜索 `encryptData` 定位加密函数（本例 `pten`），格式化后下断点，触发请求，单步查看局部变量与三个子函数；记录 `defaultKey`、`splitStr = String.fromCharCode(29)`、DES 模式/填充、RSA 公钥来源。
4. 用控制台或在线工具验证：将请求密文按 `\u001d` 拆成三段，取中间段用 DES/ECB/pkcs7+密钥解密，应得到原始参数 JSON；用 `MD5(明文+key)` 核对第一段；确认第三段 RSA 段在多次请求中固定不变。
5. 对响应 `encryptData` 直接用同一密钥 DES 解密，确认响应结构与业务字段。
6. 编写 Burp Java 扩展：请求侧解密/重加密 + 响应侧解密展示，核心是 `IHttpListener.processHttpMessage` + `IMessageEditorTab`；密钥与 RSA 段做成界面可配置项。
7. 加载扩展后在 Repeater 中以明文修改参数并发送，扩展自动重加密；服务端返回正常业务响应（如交易成功），响应在「参数明文」页签中可读，完成明文状态下的安全测试。

## PoC

```java
// 请求重加密核心逻辑（Java 侧等价实现）
String key = DES_KEY;                                  // 前端 defaultKey，8 字节
String plain = "{\"body\":{},\"header\":{...}}";        // Repeater 中改过的明文 JSON

String md5 = md5Hex(plain + key).toLowerCase();        // 第一段：MD5(明文+key)
byte[] des = desEcbPkcs7Encrypt(plain.getBytes("UTF-8"), key.getBytes()); // 第二段：DES-ECB/Pkcs7
String desHex = bytesToHex(des).toLowerCase();
String rsaHex = RSA_SEGMENT;                           // 第三段：前端固定的 RSA(DES key)，原样复用

String data = md5 + "\u001d" + desHex + "\u001d" + rsaHex;
String newBody = "{\"encryptData\":\"" + data + "\"}";
messageInfo.setRequest(helpers.buildHttpMessage(
        helpers.analyzeRequest(messageInfo).getHeaders(), newBody.getBytes("UTF-8")));
```

```java
// 响应解密展示：按 body 偏移取 body，正则取 encryptData 后 DES 解密替换
IResponseInfo respInfo = helpers.analyzeResponse(messageInfo.getResponse());
String resp = new String(messageInfo.getResponse());
String body = resp.substring(respInfo.getBodyOffset());
Matcher m = Pattern.compile("encryptData\":\"(.*?)\"").matcher(body);
if (m.find()) {
    String plainResp = new String(desEcbPkcs7Decrypt(hexToBytes(m.group(1)), key.getBytes()));
    // 将密文替换为明文后交给 IMessageEditorTab 展示（不影响发往客户端的原始响应）
}
```

```javascript
// 前端 pten 等价结论
i = md5(jsonStringify(params) + key);
r = DES_ECB_Pkcs7_encrypt(jsonStringify(params), key).toString(); // hex
n = RSA_encrypt(key);                                             // 固定值
return i + String.fromCharCode(29) + r + String.fromCharCode(29) + n;
```

## 变体与关联

- **代理链方案**：不写自研扩展而用 mitmproxy 上下游代理按规则解密/重加密见 [[tools-burp-encrypted-api-proxy-decrypt-resign]]；用 autoDecoder Flask 接口做加解密见 [[tools-burp-autodecoder-flask-custom-encrypt-decrypt-script]]；运行时调用前端函数见 [[tools-burp-js-hook-bridge-traffic-encrypt-decrypt]]。
- **协议变体**：第二段换成 AES/SM4/3DES、第一段换成 HMAC-SHA256、第三段密钥动态生成（每次请求的 RSA 段都不同，需从浏览器会话或 JS 中实时获取）、分隔符换成 `||`/`$$` 等可打印串（此时需确认密文编码中不会出现该串）。
- **响应处理变体**：若客户端也会校验响应密文，扩展需要在展示解密后重新加密再放行；只做展示时保持原始密文不变即可。
- **同类三段式国密协议**：小程序 SM2/SM3/SM4 的相似结构见 [[mobile-miniprogram-sm-crypto-protocol-burp-transparent]]。
- **边界**：密钥动态且每次由服务端下发时，需要先还原密钥获取链路；若 MD5 覆盖了服务端 nonce，需同步刷新 nonce 再重算。

## 检测与防御

- **服务端**：不要用客户端加密代替服务端安全控制；密钥应由服务端按会话签发并轮换，使用 AEAD（AES-GCM/SM4-GCM）或 HMAC + 加密组合，完整性密钥不能由客户端持有；对解密后的明文做参数校验、参数化查询与越权检查。
- **检测**：`encryptData` 的第三段 RSA 值在多请求中恒定是密钥硬编码的强特征；解密后出现扫描器 payload/异常参数；同一会话短时间大量请求且解密正常但业务参数异常；客户端 UA/证书与正常微信环境不一致（Burp CA、桌面 UA）。
- **客户端加固的边界**：DES 本身已不安全，MD5 也不是抗碰撞的完整性算法；混淆/白盒只提高逆向成本。真正防护必须落在服务端会话密钥、一次性挑战与业务授权上。
