---
id: mobile-android-sign-method-key-literal-md5-salt-data-length
title: Android sign 参数定位：jadx 交叉引用失效时改搜参数键 sign_method，复现 MD5(固定盐+request_data+长度) 重签
type: scenario
domain: mobile
path: mobile/android
technique: android-sign-key-literal-search-md5-salt-requestdata-length
aliases:
- sign_method 定位
- buildFormParam
- RuixinHttp 签名
- request_data 长度参与签名
- 固定盐 MD5 请求签名
- jadx 交叉引用失效
tags:
- android
- reverse
- jadx
- frida
- hook
- sign
- md5
- request-signature
- burp
- request-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-14'
verification:
  verified_by: verifier-V712
  verified_at: '2026-11-14T00:07:16+08:00'
  notes: 已对照原文核对（截图逐张比对 buildFormParam/MD5Utils.digest/输出）；用图 03 抓包 request_data（253 字符）复算 MD5(盐+data+len)=CE4FC15DDEBBA0BEAABEC1237A163F25 与抓包 sign 一致；update_data 不参与验签仅为原文代码观察，未验证服务端行为
---

# 一句话结论

通用词 `sign` 在 jadx 中交叉引用失效或噪声过大时，改用请求里独有的参数键字面量（本例 `sign_method`）搜索，可直接命中统一表单构造方法 `RuixinHttp.buildFormParam`：`sign = MD5Utils.digest("<硬编码盐>" + request_data + request_data.length())`，即「固定盐 + 请求 JSON 原文 + JSON 的十进制长度」拼接后 MD5（输出大写十六进制）。hook `MD5Utils.digest` 或离线复刻该拼接即可对任意篡改后的 request_data 重新签名。

# 原理

- **抓包特征**：请求为 form-urlencoded，参数含 `app_key=10000000`、`method=ruixin.authenticate...`、`sign_method=md5`、`sign=<32 位大写 hex>`、`timestamp=<毫秒时间戳>`、`request_data={...JSON...}`；改 request_data 后服务端报签名错误，说明 sign 覆盖了 request_data。
- **定位难点**：直接搜 `sign` 会命中大量第三方 SDK 常量（如华为 `com.huawei.hms.support.api.entity.pay.HwPayConstant.KEY_SIGN = "sign"`），交叉引用也不指向真正的签名调用点；`sign` 这个词被"积成"在某个类字段里时，jadx 的 Find Usages 经常失效。
- **突破方法**：搜请求中独有的参数键名 `sign_method`，命中 `com.richfit.qixin.service.network.httpapi.protocol.RuixinRequest.sign_method` 字段与 `com.richfit.qixin.service.network.ruixinhttp.RuixinHttp.buildFormParam` 中的 `arrayMap.put("sign_method", "md5")`。
- **签名实现**：`buildFormParam` 构造 ArrayMap：
  - `app_key = "10000000"`、`method = str`、`rx_token = RuixinInstance.getInstance().getRuixinAccount().token(!z)`、`sign_method = "md5"`；
  - `sign = MD5Utils.digest("64c8d2a0e0b2c0bbb611130862cd7b62" + str2 + str2.length())`；
  - `timestamp = System.currentTimeMillis()`、`request_data = str2`、`update_data = str3`（非空时）。
  其中 `str2` 即 request_data 的 JSON 原文，`str2.length()` 是它的十进制字符数（示例 253），直接拼接、无分隔符。
- **为什么可伪造**：盐 `64c8d2a0e0b2c0bbb611130862cd7b62` 与 MD5 实现都在客户端，签名只覆盖 request_data 与长度，没有服务端密钥参与；攻击者拿到一次正常请求后即可离线计算任意 request_data 的 sign，实现改包重放。
- **验证**：用抓包中的 request_data（长度 253）按 `盐+data+len` 计算 MD5 得 `CE4FC15DDEBBA0BEAABEC1237A163F25`，与抓包 sign 完全一致；Frida hook `MD5Utils.digest` 打印入参/返回值也能看到同样的拼接串与结果。
- **观察（原文未验证）**：`update_data = str3` 不参与 sign 计算，若服务端也只校验 request_data 的签名，则 update_data 可能存在被任意篡改而不触发签名错误的测试点，需实际验证。

# 触发条件

- App 请求带 `sign`、`sign_method` 等签名字段，篡改业务参数后服务端返回签名错误。
- APK 可反编译（未加固/已脱壳），能按参数键字面量搜索；有 Frida 环境用于对拍。
- 授权测试；服务端签名不含一次性 nonce/设备绑定，才可重放与爆破。

# 利用步骤

1. 抓包记录完整表单，保存 `request_data` 原文（注意 URL 编码：签名针对解码后的 JSON 字符）。
2. jadx 搜 `sign`：若命中过多 SDK 常量或无有效交叉引用，改搜请求独有键名 `sign_method`（或 `app_key`、`rx_token` 等）。
3. 进入 `buildFormParam`，确认 sign 的拼接表达式：固定盐、变量、`length()`、有无分隔符、大小写与进制。
4. 写 Frida hook `MD5Utils.digest` 打印入参/返回值，用真实请求对拍；或直接用 Python 复刻 `MD5(salt + data + str(len(data))).upper()` 与抓包值比对。
5. 在 Burp 中修改 request_data（如替换账号/参数），按相同规则重算 sign、timestamp 后放行，验证服务端接受；再结合 credential 卡自动化登录爆破。

# PoC

Python 离线重签（与 `buildFormParam` 等价）：

```python
import hashlib

SALT = "64c8d2a0e0b2c0bbb611130862cd7b62"
request_data = '{"login_type":"manual","credential":"<原 credential>","device_type":"android","is_brief":"true"}'
sign = hashlib.md5((SALT + request_data + str(len(request_data))).encode()).hexdigest().upper()
print(sign)  # 与抓包 sign 对比；示例得到 CE4FC15DDEBBA0BEAABEC1237A163F25
```

Frida 观察脚本：

```js
Java.perform(function () {
    Java.use("com.richfit.rfutils.utils.MD5Utils").digest.implementation = function (s) {
        var res = this.digest(s);
        console.log("[md5] in=" + s + " out=" + res);
        return res;
    };
});
```

# 变体与关联

- 同 App 的 credential 加密复现：[[mobile-android-credential-param-desede-md5-key-frida-reproduce]]（改登录包需两卡配合）。
- 其他签名结构：[[mobile-android-login-codesign-md5-burp-auto-resign]]（MD5(body+nonce+固定串+timestamp) + Burp 自动重签）、[[mobile-android-sign-treemap-salts-both-ends-md5-uppercase]]（TreeMap 字典序 + 盐首尾包裹）、[[mobile-android-token-md5-account-timestamp-sign-reverse]]（MD5(account+timestamp+sign)）。
- 定位方法论：[[mobile-android-okhttp-addheader-stack-native-sign-locate]]（hook addHeader 打堆栈）；当签名在 native 层时先按该卡定位入口，再决定 hook、模拟执行或静态还原。
- 通用思路：签名关键词被常量类封装导致交叉引用失效时，改搜"只有该请求才有"的参数键/接口路径字符串，命中率远高于搜 `sign`/`md5` 这类通用词。

# 检测与防御

- 服务端应把签名与一次性 nonce/时间窗、设备与会话绑定，避免"盐在客户端 + 无 nonce"的静态签名被长期离线复用。
- 服务端重算并校验 request_data 的完整性与长度；对 `update_data` 等其他参数同样纳入验签范围（如该观察属实）。
- 监控签名失败率、相同 sign/timestamp 的重放、异常高频的登录请求；关键接口加验证码与限频。
- 客户端常量混淆/字符串加密/加固可提高定位成本，但不能作为安全边界。
