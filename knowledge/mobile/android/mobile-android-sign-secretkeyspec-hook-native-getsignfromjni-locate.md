---
id: mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate
title: APP 请求签名算法定位：全局搜 sign= + Hook SecretKeySpec 构造器识别算法/密钥 + so 内 sign 字符串交叉引用定位 getSignFromJni
type: scenario
domain: mobile
path: mobile/android
technique: app-sign-secretkeyspec-hook-native-jni-locate
aliases:
- SecretKeySpec 构造器 hook
- sign 参数定位
- 全局搜索 sign=
- getSignFromJni
- BitmapkitUtils
- libjdbitmapkit.so
- JNI 签名入口定位
tags:
- android
- frida
- sign
- hook
- jni
- native
- secretkeyspec
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:35:48+08:00'
  notes: 已对照原文与全部8张截图核对：img01 抓包 sign/st/sv/eu/fv 字段、img02 JADX 全局 sign= 命中 gatewaysign 与 network.toolbox、img03 HMACSHA256 的 new SecretKeySpec(bArr2,HmacSHA256) 与构造器 hook 输出（HmacSHA256/AES 两套密钥）一致、img04-05 libjdbitmapkit.so 的 &sign= 字符串 XREF 指向 sub_127E4、img06-07 getSignFromJni 透传 sub_127E4(a1,a3..a8)、img08 loadLibrary(jdbitmapkit) 与 getSignFromJni 声明，均与卡内步骤/PoC 吻合；原文 hook 日志把参数 e 误写成 d，卡内已更正。修正一处表述：SecretKeySpec 改为 JCE 对称密钥最常见载体而非唯一载体。dedup 推荐 merge 仅因命中自身 draft，其余 top 候选均为不同定位路径的签名卡（related 0.89-0.91），保留。未验证点：未在本机复跑 Frida；10.0.2 为目标 APP 版本，非受影响版本。
---

## 一句话结论

抓包确认请求中的 `sign` 参数后，可先在 JADX 全局搜索 `sign=` 定位签名相关类；直接 hook `javax.crypto.spec.SecretKeySpec` 构造器（`$init.overload('[B','java.lang.String')`）即可打印出实际使用的算法名与密钥字节；若 Java 层只负责调用、请求参数在 `.so` 中组装，则在 IDA 中搜 `&sign=`/`sign` 字符串看交叉引用找到组装函数，再顺到 JNI 导出 `Java_com_jingdong_common_utils_BitmapkitUtils_getSignFromJni`，hook 该 Java native 方法即可记录签名入参与返回值。

## 原理

- **SecretKeySpec 是 JCE 对称密钥最常见的载体**：无论上层如何封装/混淆，HMAC、AES、DES 等对称或 MAC 算法通常会 `new SecretKeySpec(keyBytes, algorithmName)`（KeyGenerator/SecretKeyFactory 产出的密钥则需另行 hook）。因此 hook 其构造器可以绕过对上层加密类的追踪，直接拿到「算法 + 密钥」这两个关键事实。
- **Frida 构造器 hook**：Java 构造函数在 Frida 中用 `$init` 表示，需按参数签名选重载（`[B` 表示 `byte[]`，`java.lang.String`）；替换实现里必须调用 `this.$init(...)` 执行原构造逻辑，否则对象状态不完整。
- **签名代码的两条路径**：一是 Java 层组装请求并用 `Mac`/`Cipher`/`MessageDigest` 计算——全局搜 `sign=` 可找到拼接位置；二是 Java 层只做 native 声明，真正的参数拼接与签名在 `.so` 中完成。后者可用 IDA 搜索 `"&sign="`、`"sign"` 等字符串，通过 DATA XREF 找到组装函数（原文为 `sub_127E4`），再找调用它的 JNI 包装。
- **JNI 命名与定位**：静态注册的 JNI 函数名为 `Java_<包名下划线化>_<类名>_<方法名>`，在 IDA Functions/Exports 中可直接搜到；原文的 `Java_com_jingdong_common_utils_BitmapkitUtils_getSignFromJni` 只是对 `sub_127E4(a1,a3,a4,a5,a6,a7,a8)` 的透传。
- **为什么 hook Java 声明的 native 方法就够**：Frida 在 ART/JNI 边界拦截，`onEnter` 拿到的是 Java 参数（Context/String/时间戳等），`onLeave` 拿到 Java 返回值；无需还原 so 内部算法即可获得每一条请求的签名输入与输出，用于重放/复现。
- **原文的一次失败尝试**：用 hook 到的 HMACSHA256 密钥手工计算，得到的字符串长度与抓包 `sign` 不同，说明该 `sign` 并非直接由该 HMAC 产生（或还拼接了其他数据/再次编码），这也正是转去定位 native `getSignFromJni` 的原因——先确认算法不等于确认完整签名链路。

## 触发条件

- 目标 APP 请求带签名参数（`sign`/`auth` 等），可通过抓包定位；APK 可反编译（JADX/jadx-gui）。
- 测试设备可运行 Frida（Root 或可注入），目标未启用强反 Frida。
- 关键签名逻辑不在 Java 层完整可见时，需要对应 `.so` 与 IDA 可分析（未加密/未重度混淆）。

## 利用步骤

1. 抓包定位签名参数与同组参数（原文有 `sign`、`st`、`sv`、`eu`、`fv` 等），确认请求的组装形态。
2. 在 JADX 全局搜 `sign=`（勾选代码/忽略大小写），列出所有拼接签名的地方，重点看 `gatewaysign`、`network.toolbox` 等命名空间。
3. 对可疑加密调用点下 SecretKeySpec 构造器 hook，观察 `算法为:` 与 key 字节输出，确定 HMAC/AES 等算法与密钥；若可在调用栈上继续向上，定位到具体签名方法。
4. 若 Java 侧找不到 request 组装代码，判断逻辑在 `.so`：用 `unzip` 取出 `lib*.so`，IDA 搜 `"&sign="`/`"sign"` 字符串，查看 XREF 找到拼接函数（如 `sub_127E4`）。
5. 在 IDA 函数列表中搜 `Java_` 前缀找到对应 JNI 包装（如 `getSignFromJni`），确认其参数与内部调用。
6. 用 Frida hook 该 Java native 方法，打印全部入参与返回值，即可为每条请求复现签名或做重放测试。
7. 如 JNI 未按静态命名导出，则用 `Module.findBaseAddress + IDA 偏移` hook 内部函数，或在 `JNI_OnLoad`/`RegisterNatives` 处跟踪注册表。

## PoC

Hook SecretKeySpec 构造器（原文，识别算法与密钥）：

```javascript
function hook() {
    Java.perform(function () {
        var hookclass = Java.use("javax.crypto.spec.SecretKeySpec");
        hookclass.$init.overload('[B', 'java.lang.String').implementation = function (a, b) {
            var result = this.$init(a, b);
            console.log("算法为： " + b);
            console.log(a);                 // key 字节数组
            return result;
        };
    });
}
setImmediate(hook);
```

原文输出示例：`算法为：HmacSHA256` + 一串 ASCII 字节；`算法为：AES` + 16 字节密钥（说明同一 APP 内存在多套加密）。

Hook native 签名入口（原文）：

```javascript
function hook() {
    Java.perform(function () {
        var hookclass = Java.use('com.jingdong.common.utils.BitmapkitUtils');
        hookclass.getSignFromJni.implementation = function (a, b, c, d, e, f) {
            var result = this.getSignFromJni(a, b, c, d, e, f);
            console.log(">>> " + b + ' / ' + c + ' / ' + d + ' / ' + e + ' / ' + f + '\n rc= ' + result);
            return result;
        };
    });
}
setImmediate(hook);
```

IDA 侧线索（原文）：`.so` 中 `&sign=` 字符串的 DATA XREF 指向 `sub_127E4`，而 `Java_com_jingdong_common_utils_BitmapkitUtils_getSignFromJni` 直接 `return sub_127E4(a1, a3, a4, a5, a6, a7, a8)`。

## 变体与关联

- **变体（Java 层）**：hook `Cipher.getInstance`、`Mac.getInstance`、`MessageDigest.getInstance` 同样可打印算法；`SecretKeySpec` 只能拿到对称/HMAC 密钥，非对称场景改 hook `KeyFactory`/`X509EncodedKeySpec`。
- **变体（定位）**：在 `addHeader`/OkHttp interceptor 处打 Java 栈可直接定位签名方法；也可在 `JNI_OnLoad`/`RegisterNatives` 处 dump 动态注册表。
- **关联**：[[mobile-android-okhttp-addheader-stack-native-sign-locate]]（用 OkHttp addHeader 堆栈定位 native 签名）、[[mobile-android-native-sign-hash-identify-differential-md5-fixed-suffix]]（native 签名与标准哈希对拍）、[[tools-frida-rpc-active-call-native-sign-function-bypass-reverse]]（不还原算法、RPC 主动调用签名函数）、[[mobile-android-mpaas-rpcsignutil-signature-request-data-hook]]（框架级签名方法 hook）。
- **边界**：强反 Frida/完整性校验会让 hook 失效；so 被 OLLVM/字符串加密时 `"sign"` 字符串不可见，需先脱壳/解密；JNI 动态注册时无法按静态名定位；hook 到的密钥/中间值不一定等于最终 sign（如原文 HMAC 长度不匹配），需以最终返回值或完整调用链为准。

## 检测与防御

- **防御**：签名密钥与算法放服务端/安全环境，客户端仅持有不可逆派生的凭证；加入时间戳、随机数、设备指纹并做服务端校验，使截获的 sign 无法重放；关键逻辑 native 化并做反调试/反 Frida/完整性校验。
- **检测**：Frida server 端口/线程/maps 特征；`SecretKeySpec`、`getSignFromJni` 等被 hook 导致的异常调用栈；同一账号短时间内签名参数模式异常或重放请求。
- **加固**：OLLVM、字符串加密（隐藏 `&sign=` 字面量）、strip 符号、JNI 动态注册、签名函数内联与多路径校验。
