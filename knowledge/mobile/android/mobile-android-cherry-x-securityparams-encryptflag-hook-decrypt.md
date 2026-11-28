---
id: mobile-android-cherry-x-securityparams-encryptflag-hook-decrypt
title: Cherry X（icitic）移动平台加密流量逆向：SecurityParams 解密入口与 SessionManager 随机会话密钥 Hook
type: scenario
domain: mobile
path: mobile/android
technique: cherryx-securityparams-encryptflag-hook-decrypt
aliases:
- Cherry X 加密流量
- icitic 移动平台
- SecurityParams.decryptBusiness
- SecurityParams.decryptResponse
- encryptBusiness encryptFlag
- getSessionkey
- getENSRKey
- getCRKey
- 移动业务报文解密
tags:
- android
- mobile
- reverse
- frida
- hook
- traffic
- encryption
- 3des
- rsa
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V698
  verified_at: '2026-11-13T20:15:49+08:00'
  notes: 已对照原文与全部13张截图核对：图01 icetic/cherry 包结构与 SecurityParams 类；图02 icitic/cherryx 官网；图03 decryptBusiness hook 参数（dataPackage.business 密文）与返回明文（act=stats 收件箱 JSON）；图04 decryptResponse hook 返回明文；图05/06 encryptParams 源码（encryptFlag/hashFlag=1/MD5(busStr)/app_code Base64/business 组装）；图07 encryptBusiness 源码（FLAG_ENCRYPT_3DES→三个 SessionManager key→desEncrypt；FLAG_ENCRYPT_CBRSA→rsaEncrypt；else UTF-8）；图08 常量 FLAG_ENCRYPT_3DES=1/AES=2/RC5=3/CBRSA=4、FLAG_HASH_MD5/SHA1、FLAG_SIGNATURE_MD5withRSA/SHA1withRSA；图09-12 getENSRKey→getSrKey(SR)、getCRKey→getCrKey(getClientRandom())、getSessionkey→getSessionkey(sessionkey)；图13 Frida 日志三 key 返回 53146/83A47/691020，均与库内卡片一致（knowledge 卡已按截图补充常量与 getter 细节，比 staging 草稿更全，无错误需改）。原文总结称平台“大都是以 SM4 加密”与截图常量/代码（3DES/AES/RC5/CBRSA，无 SM4）不一致，卡内已在“加密算法分支”和“算法分支存疑”两处如实标注存疑并保持 confidence medium，处理得当。原文无 CVE/版本区间，未设 affected_versions 正确。dedup：首候选为卡自身 exact，其余 mobile-android-aes-random-key-hook-fixed-iv-decrypt、param-encryption-des-md5、uniapp-okhttp、sm2-sm4-sm3、mpaas 等均 related/new（平台/类名/算法/密钥来源不同），dedup_review
    成立；dup-scan.json 无涉及本篇 pair。未验证点：未实际 hook 复跑；卡片 PoC 为按类名编写的最小示意（原文未给脚本）；无 sources/source_url。
---

## 一句话结论

使用 Cherry X（icitic）移动开发平台的 App 会把请求/响应业务体放在 JSON `dataPackage.business` 中做 Base64 加密，统一由 `com.icitic.mobile.cherry.http.SecurityParams` 的 `decryptBusiness`（请求）/`decryptResponse`（响应）/`encryptBusiness`（加密）处理，`encryptBusiness` 按 `encryptFlag` 分支走 3DES 或 RSA，密钥由 `SessionManager` 的 `getENSRKey`/`getCRKey`/`getSessionkey` 在登录后随机生成；脱壳定位到这些类方法后用 Frida hook 解密函数返回值或密钥 getter，即可直接拿到业务明文，无需复现完整算法与密钥派生。

## 原理

- **报文结构**：HTTP body 为 JSON，业务数据在 `dataPackage.business` 字段（Base64 密文），同层还有 `encryptFlag`（是否加密）、`hashFlag`（是否带 hash 校验）、`signatureFlag`、`encryptionType`、`app_code`、`hash` 等控制字段；响应包同样把业务体放在 `business` 中。`app_code` 由平台把 appCode 字符串做 Base64（`securityService.bytesToBase64(appCode.getBytes(charset))`）后放入，`hash` 是加密后 `business` 字符串的 MD5（`hashFlag=1` 时）。
- **平台统一加解密入口**：脱壳后按抓包关键字全局搜索，可定位到 `com.icitic.mobile.cherry.http.SecurityParams`：`decryptBusiness` 解请求、`decryptResponse` 解响应、`encryptBusiness` 做加密，业务代码统一走该封装，因此改一处即可观察全站明文。`encryptParams` 负责组装 `encryptFlag`/`hashFlag`/`app_code`/`hash`/`business` 等字段后交给 HTTP 层。
- **加密算法分支**：类常量给出 `FLAG_ENCRYPT_3DES=1`、`FLAG_ENCRYPT_AES=2`、`FLAG_ENCRYPT_RC5=3`、`FLAG_ENCRYPT_CBRSA=4`（另有 `FLAG_HASH_MD5=1`/`FLAG_HASH_SHA1=2`、`FLAG_SIGNATURE_MD5withRSA=1`/`FLAG_SIGNATURE_SHA1withRSA=2`）。`encryptBusiness` 截图中只展示两条分支：`FLAG_ENCRYPT_3DES` 调用 `sec.desEncrypt(key1,key2,key3,business)`（三个 key 均来自 SessionManager），`FLAG_ENCRYPT_CBRSA` 调用 `sec.rsaEncrypt(business)`，其余值直接按 UTF-8 返回明文；抓包中出现最多的是 3DES。原文总结另称该平台"大都是以 SM4 来加密"，但常量与代码未见 SM4，属与截图不一致的存疑说法，实际目标需按版本复核（本卡按截图代码记录）。
- **随机会话密钥**：加解密 key 不在代码中硬编码。`getENSRKey` 实际调用 `ServicesFactory.getSecurityVersionService().getSrKey(SR)`，`getCRKey` 调用 `getCrKey(getClientRandom())`，`getSessionkey` 调用 `getSessionkey(sessionkey)`，三者均经 `com.icitic.mobile.cherry.http.SessionManager` 取得；原文 hook 日志显示某次会话三个值分别为 `53146`/`83A47`/`691020`，且每次登录都会更换（随机 key）。因此离线复现算法的成本高，而运行时 hook 密钥 getter 或解密函数更直接。
- **为什么 hook 解密函数有效**：客户端拿到响应后必须解密成明文才能渲染业务，解密函数的返回值就是明文；同一进程内 Frida 直接读返回值，不需要处理 TLS 层或应用层加密细节，也能绕开"密钥每次登录变化"的问题。
- **抓包环境**：原文在 iOS 端抓 HTTPS 包（`User-Agent: CIBWbg/2.4.3 (iPhone; iOS 14.2)`），逆向对象是 Java 类（Android/跨平台实现），说明同一后端/同一套 `com.icitic.mobile.cherry` 代码被多端复用；两端都可用同思路定位与 hook。

## 触发条件

- 目标 App 使用 Cherry X（icitic）移动平台，存在 `com.icitic.mobile.cherry.http.SecurityParams` / `SessionManager` 类（或类名被混淆时可从抓包关键字、`business` 字段处理逻辑回溯）。
- 具备 Frida 注入条件：Android root + frida-server，或 iOS 越狱；App 未启用强反调试/反注入，或已绕过。
- App 若加固，需先脱壳（整体 dump/运行时类加载）才能静态定位类方法；不脱壳也可直接按包名盲 hook。
- 已能抓到 HTTPS 流量（代理 + 安装 CA，或配合 SSL unpinning），并能登录产生会话密钥。
- 仅用于授权测试与自有 App 的接口分析。

## 利用步骤

1. 抓包确认 `dataPackage.business` 为 Base64 密文，记录 `encryptFlag`/`hashFlag`/`signatureFlag`/`encryptionType` 等字段及请求与响应两侧的差异。
2. 对 APK 脱壳后用 jadx/全局搜索 `cherry`、`SecurityParams`、`decryptBusiness`、`business` 等关键字定位类；确认 `SecurityParams` 的请求/响应解密方法。
3. 跟踪 `encryptBusiness`，记录 `encryptFlag` 各取值对应的分支（3DES/RSA，若遇到其他值如 SM4 需另行确认），以及填充/编码方式（Base64、hash 校验）。
4. 跟踪 `getENSRKey`/`getCRKey`/`getSessionkey` 到 `SessionManager`，确认密钥生成时机（登录后、每次登录更换）与返回类型。
5. Frida attach 目标进程，hook `decryptBusiness`/`decryptResponse` 打印返回值（字符串或字节数组），或 hook 三个 key getter 取密钥后在本地解密。
6. 将 hook 到的明文与原始请求/响应按时间或字段对应，继续做接口参数分析、越权/重放测试；必要时同时 hook 加密函数以构造合法请求。

## PoC

原文未提供 Frida 脚本源码，仅给出 hook 成功后的明文截图；以下为按文中类/方法名编写的最小示意（方法签名与返回类型需按目标版本调整，不保证直接可用）：

```javascript
Java.perform(function () {
    var SP = Java.use('com.icitic.mobile.cherry.http.SecurityParams');

    // 请求业务体解密：直接打印明文返回值
    SP.decryptBusiness.overloads.forEach(function (m) {
        m.implementation = function () {
            var r = m.apply(this, arguments);
            console.log('[decryptBusiness] ' + r);
            return r;
        };
    });

    // 响应业务体解密
    SP.decryptResponse.overloads.forEach(function (m) {
        m.implementation = function () {
            var r = m.apply(this, arguments);
            console.log('[decryptResponse] ' + r);
            return r;
        };
    });

    // 会话密钥 getter：观察随机 key 及其变化
    var SM = Java.use('com.icitic.mobile.cherry.http.SessionManager');
    ['getENSRKey', 'getCRKey', 'getSessionkey'].forEach(function (name) {
        if (!SM[name]) return;
        SM[name].overloads.forEach(function (m) {
            m.implementation = function () {
                var r = m.apply(this, arguments);
                console.log('[' + name + '] ' + r);
                return r;
            };
        });
    });
});
```

- 若类被混淆，可改用 `Java.enumerateLoadedClasses` 按 `cherry`/`Security` 关键字筛选，或 hook `okhttp3.RequestBody`/`ResponseBody` 先拿密文与 URL 再回溯。
- 响应解密返回字节数组时，打印前先 `Java.array('byte', r)` 转字符串或写入文件。
- 原文截图显示 `decryptBusiness`/`decryptResponse` 返回值即为 JSON 明文，可作为 hook 是否命中的判据。

## 变体与关联

- **同类通用手法**：不定位业务类，直接 hook OkHttp `RequestBody.create`/`RealCall.getResponseWithInterceptorChain` 打印明文或密文，见 [[mobile-android-uniapp-traffic-capture-okhttp-hook-encryption-locate]]；mPaaS 框架签名原文 hook 见 [[mobile-android-mpaas-rpcsignutil-signature-request-data-hook]]。
- **随机密钥类场景**：固定随机 key 后用固定 IV 离线解密见 [[mobile-android-aes-random-key-hook-fixed-iv-decrypt]]；3DES/JNI key hook 见 [[mobile-android-udid-3des-jni-key-hook-fixed-iv]]。
- **算法分支存疑**：原文类常量只有 `FLAG_ENCRYPT_3DES/AES/RC5/CBRSA`（1/2/3/4），`encryptBusiness` 截图只实现 3DES 与 CBRSA，但总结称平台多用 SM4；若目标实际走国密，可参考 [[mobile-android-sm2-sm4-sm3-native-key-patch-fixed-traffic-decrypt]] 的 native key patch 思路。
- **多端复用**：同一 `com.icitic.mobile.cherry` 后端同时服务 iOS 与 Android 客户端；iOS 侧可在对应 OC/Swift 方法或网络库层 hook，思路一致。
- **加固场景**：类定位前需脱壳；可参考库内 Android 加固/整体 dump 相关卡。

## 检测与防御

- **该卡为授权测试/逆向分析技术**，防御重点在客户端与服务端两层：密钥与会话派生放 native/Secure Enclave/Keychain，避免纯 Java 常量；关键加解密用 native 实现并做混淆。
- **反注入**：检测 Frida/Xposed/LSPosed 特征（端口、maps、线程名、hook 框架类）、完整性校验与应用签名校验；对调试器与注入行为做运行时检测。
- **传输与接口**：证书 Pinning/mTLS；请求签名 + 时间戳/nonce 防重放；服务端对业务参数做权限校验，不依赖客户端加密作为唯一保护。
- **检测信号**：异常进程注入、hook 框架类加载、同一账户短时间多端/异常客户端指纹、重放请求；发现后轮换会话密钥并审计接口调用。
