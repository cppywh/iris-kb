---
id: mobile-android-credential-param-desede-md5-key-frida-reproduce
title: Android 登录 credential 加密参数复现：jadx 按参数名定位 CipherUtil + Frida 替换 implementation 直接调用原方法生成任意凭证
type: scenario
domain: mobile
path: mobile/android
technique: android-credential-param-jadx-locate-frida-direct-call
aliases:
- encryptTokenpassword
- credential 加密逆向
- CipherUtil.encryptTokenpassword
- DESede 参数加密
- MD5 扩展 3DES 密钥
- Frida 直接调用加密方法
tags:
- android
- reverse
- frida
- hook
- parameter-encryption
- desede
- 3des
- md5
- base64
- credential
- request-forgery
- burp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-14'
verification:
  verified_by: verifier-V712
  verified_at: '2026-11-14T00:07:14+08:00'
  notes: 已对照原文核对（11 张截图逐张比对 AuthApi.login/encryptTokenpassword/buildFormParam）；用图 03 抓包 request_data 独立复算 sign=CE4FC15DDEBBA0BEAABEC1237A163F25 与抓包一致；DESede 采用 ECB 模式为截图中加密调用无 IV 参数推断，未动态验证；服务端是否仅校验密文未验证
---

# 一句话结论

App 登录包的 `credential` 由 `CipherUtil.encryptTokenpassword(username, id_card, password, old_password)` 生成：方法内把 user_name/password/old_password/timestamp/ext_token/id_card/auth_type 组装成 JSON，再用「`extendBytes(MD5(KEY_3DES))` 作密钥的 DESede/ECB」加密并 Base64。APK 未混淆时 jadx 直接搜参数名 `credential` 即可定位到调用点；Frida attach 后替换 `encryptTokenpassword` 的 implementation、用固定测试账号调用原方法，就能让 App 自己算出任意用户名/密码组合的合法 credential，支撑登录爆破与改包测试。

# 原理

- **抓包特征**：登录请求 `POST /core/auth/V2/login`（form-urlencoded），`request_data` 是一个 JSON，如 `{"login_type":"manual","credential":"<Base64 密文>","device_type":"android","is_brief":"true"}`，同时带 `sign`、`timestamp`。两次抓包中 credential、sign、timestamp 在变而其余业务字段不变，可先推断签名覆盖 request_data。
- **按参数名定位**：jadx 全局 Code 搜索字面量 `credential`，命中 3 处——`com.richfit.qixin.service.network.httpapi.AuthApi` 的 `login`、`resetPBPassword`、`updatePBPassword`。`login` 中直接可见 `hashMap.put("credential", CipherUtil.encryptTokenpassword(str, str2, str3, ""))`，点击进入加密方法。
- **入参语义**：结合方法体 `hashMap.put("user_name", AccountConvert.convertAuthUsername(str))`、`hashMap.put("password", str3)`、`hashMap.put("old_password", str4)`、`timestamp = System.currentTimeMillis()`、`ext_token = ""`、`if (id_card 非空) put`、`auth_type = "partybuild"`，可确定 `str=username`、`str2=id_card`、`str3=password`、`str4=old_password`；首次登录时本地还没有身份证号，`str2` 为空。
- **加密实现**：`encrypt(str)` 返回 `base64Encode(encrypt(CIPHER_ALGORITHM_DESEDE, str.getBytes(), extendBytes(digest(DIGEST_ALGORITHM_MD5, KEY_3DES))))`，即 3DES（DESede），密钥材料是对常量 `KEY_3DES` 做 MD5 后再扩展成 24 字节；密文 Base64 输出。DESede 常用 ECB 模式（代码未显式给 IV），相同明文块产生相同密文块，因此同一账号不同时刻的 credential 只有含 `timestamp` 的那一块不同——截图中 hook 输出与抓包值首尾大量密文块相同、中间一块不同，正是这个原因。
- **为什么可复现**：参与 credential 的只有本地可控字段与本地毫秒时间戳，没有服务端下发的挑战/随机数；密钥与算法全部在客户端。与其静态还原 `KEY_3DES`/`extendBytes`，不如 hook 方法本身——Frida 替换 `implementation` 后调用原方法，等于让 App 用真实密钥帮攻击者生成密文，完全绕开密钥细节。
- **测试意义**：用 Burp 拦截登录，把 `request_data` 中的 credential 换成对目标账号/密码生成的新密文，再按签名规则重算 `sign`（见关联卡），即可在无验证码时进行账号枚举与口令爆破，或验证服务端是否真的只校验密文。

# 触发条件

- App 对登录凭据做客户端加密，Burp 只能看到 Base64 密文；服务端凭据校验依赖该密文。
- APK 未加固/未混淆到不可读，可直接 jadx 搜索参数名；或已按脱壳卡拿到真实 dex。
- 有 Frida 动态环境（attach 到已登录界面即可，类已加载），无强反调试。
- 授权测试；服务端无验证码或严格限频时，该原语才能转化为爆破/撞库危害。

# 利用步骤

1. 抓包记录登录请求，确认 `credential` 位于 `request_data` JSON 内，并与 `sign`、`timestamp` 联动。
2. jadx 搜索字面量 `credential`（参数名比 `encrypt`/`cipher` 更精准），命中 `AuthApi.login` 的 `hashMap.put` 调用，跟进 `CipherUtil.encryptTokenpassword`。
3. 阅读方法体，列出参与 JSON 的字段与四个入参的语义；确认哪些字段本地可控（首次登录 id_card 为空、old_password 为空）。
4. 写 Frida 脚本替换 `encryptTokenpassword.implementation`，在该方法被真实调用或主动调用时打印入参与返回密文；用固定测试串与抓包密文的相同明文块对比，确认定位正确。
5. 抓取一次真实登录的完整 `request_data`，用同一账号/密码手动调用原方法生成 credential，替换后重算 sign 再放行，验证服务端接受。
6. 组合 Burp Intruder/插件：对字典中的每个账号密码生成 credential + sign，自动化账号枚举/爆破。

# PoC

最小 Frida 脚本（attach 模式，原文所用）：

```js
Java.perform(function () {
    var CipherUtil = Java.use("com.richfit.qixin.utils.CipherUtil");
    CipherUtil.encryptTokenpassword.implementation = function (username, idCard, password, oldPassword) {
        // 参数映射：str1=用户名，str2=id_card（首次登录为空），str3=密码，str4=old_password
        var res = this.encryptTokenpassword("test1", "", "123456", "");
        console.log("[credential] " + res);
        return res; // 返回伪造密文替换真实请求结果
    };
});
```

启动：`frida -U -f <包名> -l credential_encrypt.js`（spawn）或 `frida -U <进程名> -l credential_encrypt.js`（attach）。主动调用时注意每次都会取新的 `System.currentTimeMillis()`，密文与历史抓包不会逐字节一致，但对拍首尾相同密文块即可确认。

# 变体与关联

- 同 App 的 `sign` 复现：[[mobile-android-sign-method-key-literal-md5-salt-data-length]]（若要改包，必须两卡配合）。
- 同类参数加密：[[mobile-android-param-encryption-des-md5-timewindow]]（DES/ECB + `MD5(str2+盐+时间窗)` 密钥）、[[mobile-android-udid-3des-jni-key-hook-fixed-iv]]（3DES-CBC + JNI 返回固定 key + 固定 IV）、[[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]（AES + hook 固定随机 key）。
- 定位方法论可迁移：优先搜请求/响应里出现的参数名或键名字面量；被混淆/加固时改走网络层 hook（如 [[mobile-android-okhttp-addheader-stack-native-sign-locate]] 的 addHeader 堆栈）或对象序列化边界取明文。

# 检测与防御

- 客户端加密不构成安全边界：攻击者可在同设备上调用原方法生成任意密文。服务端应引入服务端下发的挑战/一次性 nonce，并绑定设备指纹与会话，使密文不可离线复用。
- 登录接口加验证码、失败计次、IP/设备维度限频与异常速率告警；对同一时间窗内大量不同用户名的 credential 尝试做风控。
- 客户端加混淆/字符串加密/加固提高定位与 hook 成本（参见 APK 反混淆、脱壳相关卡），但不能替代服务端控制。
