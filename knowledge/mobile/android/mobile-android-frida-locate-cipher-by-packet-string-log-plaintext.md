---
id: mobile-android-frida-locate-cipher-by-packet-string-log-plaintext
title: 按抓包特征字符串定位 Android 加密调用链并用 Frida hook 打印明文（multipart jsonstr → CipherUtil → DES）
type: scenario
domain: mobile
path: mobile/android
technique: android-packet-string-locate-cipher-hook-plaintext
aliases:
- jsonstr 定位加密函数
- 抓包特征串全局搜索
- Frida hook 加密方法打印明文
- multipartEntity.addPart 加密参数
- showself CipherUtil DES
tags:
- mobile
- android
- frida
- reverse
- hook
- des
- traffic-decrypt
- jadx
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V777
  verified_at: '2026-11-14T19:32:12+08:00'
  notes: 已对照原文全文与25图核对：抓包 jsonstr 密文与 sign 参数(图01)、jadx 搜 jsonstr(图02)、addPart(jsonstr,new StringBody(a2,...)) 与 a2=com.showself.f.a.a(str2,Utils.h())(图03)、类 a 编译自 CipherUtil.java 且 a()→new b(str2).b(str)(图04，故卡题 CipherUtil 命名属实)、b 构造 Security.addProvider+DES 两个 Cipher init(1,d)/init(2,d)(图05)、d() 取前 8 字节 SecretKeySpec(bArr2,"DES")(图06)均一致；案例2 App-Info/visitor_sign 图07-17 与既有 verified 卡 mobile-android-appinfo-header-visitor-sign-objection-method-trace 完全对应；案例3 京东 sign 图18-25 与既有 draft 卡 mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate 完全对应；两份 reject 草稿在 ingest/rejected/drafts 可查，案例2/3 merge 合理。已修：调用链顺序改为先用 CipherUtil 得 a2 再 addPart（原文图03 顺序），一句话结论的 hook 行为描述改为打印参数并调用原方法返回。提示：原文 hook 脚本 return a（明文）未验证服务端可接受，卡已按分析原语定位并在原理注明；图01 实际请求体为 x-www-form-urlencoded 的 jsonstr 参数而代码为 MultipartEntity.addPart，字段名一致不影响定位方法。dedup 候选均非同链；dup-scan 无涉及 pair。无 affected_versions（原文未标 App 版本）；frontmatter 无 sources/source_url（按 brief 不应写）。未验证点：未实际运行 Frida 复测。需注意：案例3 合并目标卡目前仍为 draft，其后续若被删除则该案例覆盖受损。
---

## 一句话结论

对未加壳 App，先抓包取密文中稳定出现的字段名/特征串（如 multipart 参数 `jsonstr`），在 jadx 全局搜索该字符串定位 `multipartEntity.addPart("jsonstr", new StringBody(a2, ...))`，顺调用链找到 `a2 = CipherUtil.a(str2, Utils.h())` 及其内部 `new b(key).b(str)`（DES，密钥取 `Utils.h()` 返回串的前 8 字节），再写 Frida 脚本 hook 加密方法 `b(String).overload("java.lang.String")`，在 implementation 中 `console.log` 参数（并调用原方法返回保持业务继续），即可在运行时拿到每条请求的加密前明文，用于协议分析和后续改包。

## 原理

- 加密参数在传输层只表现为密文，但业务代码里必然在“加密前”持有明文，且在组包代码附近能通过参数名（如 `jsonstr`）被静态检索到；这是从流量特征反查代码的通用入口。
- 该 App 的调用链为：组包方法先调用加密函数 `com.showself.f.a.a(str2, Utils.h())` 得到 `a2`，再 `multipartEntity.addPart("jsonstr", new StringBody(a2, ...))`；加密实现为 `com.showself.f.b.b(String)`：`Security.addProvider`、`Key d(byte[])` 取密钥前 8 字节、`Cipher.getInstance("DES")` 初始化 ENCRYPT/DECRYPT 两个实例 → 返回密文。
- Frida 的 `Java.use` 包装方法后给 `.implementation` 赋新函数即可拦截；在回调里调用 `this.b(a)`（或 `this.b.overload(...).call(this, a)`）执行原逻辑，再打印参数 `a`，既不影响业务又能观察明文。重载方法必须用 `.overload("java.lang.String")` 精确匹配，否则 Frida 报 overload 歧义。
- 若目标是“让服务端收到明文”，把返回值改成明文并不保证服务端接受（服务端通常按约定解密），因此本技巧定位为分析/取证原语；真正改包应在还原算法后自行加密。

## 触发条件

- App 未加壳或已脱壳，jadx 能搜到字符串与类（原文明确“没有加壳”）；
- 能抓包获得稳定的明文特征串（字段名、固定 JSON key 等）；
- 设备可运行 frida-server 且版本/架构匹配，能 attach 目标进程；
- 目标方法名/签名在反编译代码中可读（未强混淆）。

## 利用步骤

1. 抓包，观察密文请求中的结构特征（本例 multipart 字段 `jsonstr`，值是一条长密文）；
2. jadx 全局搜索该字符串，定位 `multipartEntity.addPart("jsonstr", new StringBody(a2, ...))`，向上追溯 `a2` 来源；
3. 跟进 `com.showself.f.a.a(str, Utils.h())` 到 `com.showself.f.b.b(String)`，确认加密算法（DES）与密钥来源（`Utils.h()` 前 8 字节）；
4. 写 Frida 脚本 hook 该方法并打印参数：
   ```javascript
   function hook() {
     Java.perform(function () {
       var b = Java.use("com.showself.f.b");
       b.b.overload("java.lang.String").implementation = function (a) {
         console.log(a);          // 加密前明文
         var ret = this.b(a);     // 执行原加密逻辑
         return ret;              // 或 return a 观察客户端行为
       };
     });
   }
   setImmediate(hook);
   ```
5. 触发 App 业务请求，在 frida 控制台查看明文；结合抓包对照密文验证字段。

## PoC

```javascript
Java.perform(function () {
  var b = Java.use("com.showself.f.b");
  b.b.overload("java.lang.String").implementation = function (a) {
    console.log("[plaintext] " + a);
    return this.b(a);
  };
});
```

## 变体与关联

- 变体：若方法被混淆/动态注册，可改为 hook `javax.crypto.Cipher.doFinal` 或 `SecretKeySpec` 构造函数定位算法与密钥；native 加密则 hook JNI 函数。
- 关联：SecretKeySpec 识别算法与密钥、App-Info 协议逆向、DESede 凭证参数复现等移动端加密逆向卡。
- 边界：强混淆/加壳时字符串搜索失效，需要脱壳或动态 classloader 处理；hook 返回明文可能改变业务行为。

## 检测与防御

- 检测：进程中出现 frida 特征（线程名、`frida:rpc` 字符串、注入模块）；调试端口与 ptrace 附加。
- 防御：加壳/字符串加密/方法混淆提高静态定位成本；关键加密放 native 并做 Frida 检测；服务端校验请求格式避免客户端可轻易伪造。
