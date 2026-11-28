---
id: mobile-android-appinfo-header-visitor-sign-objection-method-trace
title: Android 请求头 App-Info 协议逆向：Base64 JSON + visitor_sign=MD5("visiter="+Client.p()+"&y-device="+Client.o())，objection 挂方法 dump 返回值
type: scenario
domain: mobile
path: mobile/android
technique: android-appinfo-header-visitor-sign-objection-trace
aliases:
- App-Info 逆向
- visitor_sign
- IRequestHeaderConverter
- VisitorManager.a
- MDUtils MD5
- objection watch class_method
- Client.p Client.o
- 漫画 App 协议分析
tags:
- mobile
- android
- reverse
- protocol
- objection
- frida
- signature
- md5
- base64
- http-header
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V754
  verified_at: '2026-11-14T12:38:22+08:00'
  notes: 已对照原文与全部 11 张图核对：图01 抓包 App-Info Base64；图02 AppInfoModel 实现 IRequestHeaderConverter、HTTP_HEADER_NAME=App-Info；图03 convert() put(toBase64())；图04 Base64 解码出含 android_id=34f770f3177f0146、visitor_sign=d9a0e9219e8e8cf2c1729f0716da8389、app_secret_sign 等字段的 JSON；图05 构造函数 visitor_sign=VisitorManager.a.a()、android_id=Client.o()、imei=Client.h()、mac=Client.q()、phoneNumber=Client.k()；图06 VisitorManager.a()=MDUtils.a("visiter="+Client.p()+"&y-device="+Client.o(),"UTF-8")；图07 MessageDigest.getInstance("MD5")；图08 objection dump VisitorManager.a()=d9a0e9219e8e8cf2c1729f0716da8389；图09 Client.p()=A:34f770f3177f0146；图10 Client.o()=34f770f3177f0146；图11 在线 MD5 32 位小写与公式一致（本机复算一致）。原文未展示用伪造头实际发包的最终结果，属签名原语复现（与同类已 verified 的 sign 逆向卡定位一致），卡内已如实注明；objection 截图中完整全限定类名被遮挡，PoC 的 com.kuaikan.comic.manager.* 来自图 09/10 可见包名与图 08 可见 manager 段，卡内已提醒以目标 APK 为准。dedup 候选均为 related/不同入口，保留新卡。原文未标注 App 版本，未设 versions。frontmatter 无 sources/source_url（全库惯例）。PoC 未在目标 App 上实跑。
---

## 一句话结论

当 Android 应用的请求头 `App-Info` 是一段 Base64 JSON、其中的 `visitor_sign` 又由多层混淆的方法生成时，可在 jadx 中顺着 `IRequestHeaderConverter.convert()` 找到 `AppInfoModel` 与 `VisitorManager.a()`，发现签名是 `MD5("visiter=" + Client.p() + "&y-device=" + Client.o())`；随后用 objection 的 `android hooking watch class_method ... --dump-args --dump-return` 直接 dump 这两个方法在运行时的返回值，即可在不完全逆清混淆逻辑的情况下复现签名、伪造/自动化构造 App-Info 头。

## 原理

- **请求头来源**：抓包可见每个请求都带 `App-Info`，值是 Base64。全局搜索 `App-Info` 定位到 `AppInfoModel extends BaseModel implements IKeepClass, IRequestHeaderConverter`；其 `convert()` 把 `toBase64()` 的结果放进 `HashMap`，键为 `HTTP_HEADER_NAME = "App-Info"`，即这是一个 OkHttp 拦截器风格的自定义请求头转换器。Base64 解码后是包含 `android_id`、`devt`、`model`、`dpi`、`user_group`、`visitor_sign` 等字段的 JSON。
- **签名字段构造**：`AppInfoModel` 构造函数里逐项填充设备信息（`Client.o()` 取 android_id、`Client.h()` 取 imei、`Client.q()` 取 mac、`Client.k()` 取手机号等），其中 `visitor_sign = VisitorManager.a.a()`。跟进 `VisitorManager.a()`：
  ```java
  String a2 = MDUtils.a("visiter=" + Client.p() + "&y-device=" + Client.o(), "UTF-8");
  return a2;
  ```
  `MDUtils` 内部是标准的 `MessageDigest.getInstance("MD5")`；`PatchProxy`/Robust 热修复包装让静态阅读更绕，但最终仍是 MD5。
- **为什么用运行时 hook 而不是硬逆**：`Client.p()`/`Client.o()` 可能经过加固/混淆/多层调用，静态还原成本高；而 `VisitorManager.a()` 的入参就是这两个方法的返回值，直接用 objection 挂方法 dump 返回值即可拿到“加密前的真实输入”。本例 dump 出 `Client.p()` = `A:34f770f3177f0146`、`Client.o()` = `34f770f3177f0146`，拼成 `visiter=A:34f770f3177f0146&y-device=34f770f3177f0146`，MD5 小写为 `d9a0e9219e8e8cf2c1729f0716da8389`，与 App-Info JSON 中的 `visitor_sign` 完全一致，公式验证通过。
- **安全含义**：该签名只证明“知道客户端算法 + 当前设备值”，`visiter`、`y-device` 等值都由客户端提供或可在运行时读到；能运行 App/注入 Frida 的攻击者可以复算任意请求的 `visitor_sign`，服务端若只把它当防篡改/人机校验，就退化为可伪造的格式校验。其他 `app_secret_sign` 等字段若也由客户端计算，同样需要按相同思路逐个定位。

## 触发条件

- Android 应用请求带 `App-Info`（或类似的 Base64 请求头）且其中含签名/设备字段；应用可反编译（jadx/apkanalyzer）。
- 设备/模拟器可运行 frida-server，能 attach 目标进程；SSL Pinning 已绕过（本例另行绕过）。
- 签名算法在 Java/Kotlin 层可被 hook（若在 native 层，需改用 JNI trace / Frida native hook）。
- 授权测试环境。

## 利用步骤

1. 抓包确认 `App-Info` 请求头；Base64 解码观察 JSON 字段（`android_id`、`devt`、`user_group`、`visitor_sign` 等）。
2. jadx 全局搜索 `App-Info`/`IRequestHeaderConverter`，定位 `AppInfoModel` 与 `convert()`/`toBase64()`，确认值就是 Base64 JSON。
3. 跟踪 `visitor_sign` 的赋值：到 `VisitorManager.a()`，记录其拼接串与 `MDUtils`（MessageDigest MD5）。
4. 在目标进程上启动 objection，挂 `VisitorManager.a`、`Client.p`、`Client.o`（必要时把类的全限定名替换为实际包名），触发一次请求，dump 参数与返回值。
5. 用 dump 出的返回值在本地拼接 `visiter=<p>&y-device=<o>` 并 MD5（32 位小写），与 App-Info 中 `visitor_sign` 对比，验证公式。
6. 以同样的 JSON 结构构造任意设备字段的 App-Info，重新计算 `visitor_sign` 后 Base64，用于自动化请求/改包；服务端若还有其他签名（`app_secret_sign` 等），按同样方法继续定位。
7. 若需脱离 App 复算，可对 `Client.p()/Client.o()` 的返回值来源（设备 ID/随机 visitor 值）继续追踪，或直接把运行时值固定。

## PoC

```bash
# 运行时 dump 方法返回值（objection）
objection -g com.kuaikan.comic explore
android hooking watch class_method com.kuaikan.comic.manager.VisitorManager.a --dump-args --dump-return
android hooking watch class_method com.kuaikan.comic.Client.p --dump-args --dump-return
android hooking watch class_method com.kuaikan.comic.Client.o --dump-args --dump-return
# 触发请求后观察返回：
#   Client.p() -> A:34f770f3177f0146
#   Client.o() -> 34f770f3177f0146
#   VisitorManager.a() -> d9a0e9219e8e8cf2c1729f0716da8389
```

```python
import base64, hashlib, json

p = "A:34f770f3177f0146"      # Client.p() 的运行时返回值
o = "34f770f3177f0146"        # Client.o() 的运行时返回值
sign = hashlib.md5(("visiter=" + p + "&y-device=" + o).encode()).hexdigest()
assert sign == "d9a0e9219e8e8cf2c1729f0716da8389"

app_info = {  # 保留目标 App-Info 的字段结构，按需修改设备字段
    "android_id": o, "devt": 2, "model": "SM-N976", "user_group": "normal",
    "visitor_sign": sign, "width": 1080, "height": 1920,
}
print(base64.b64encode(json.dumps(app_info, separators=(",", ":")).encode()).decode())
```

说明：包名与类名来自原文截图（com.kuaikan.comic），实际分析时以目标 APK 为准；`App-Info` JSON 的完整字段与顺序以抓包为准，服务端可能校验部分字段。

## 变体与关联

- **纯静态复算**：若方法未被加固，可直接按 `VisitorManager.a`/`MDUtils` 复刻；本例因 PatchProxy/Robust 包装与设备值来源复杂，运行时 dump 更短平快。
- **native 签名**：签名在 SO 层时改用 Frida native hook/JNI trace，参考 [[mobile-android-native-so-getsign-xor-devid-smiletozz-md5]]。
- **objection 方法追踪**：objection `watch class_method` 的另一种用法（广告跳过、事件伪造）见 [[mobile-android-objection-method-trace-frida-forged-motionevent-splash-ad-skip]]。
- **同类客户端签名复刻**：小程序 MD5 排序签名见 [[web-generic-auth-miniprogram-md5-charsort-sign-forgery]]；API 签名仅覆盖部分方法/无时效的绕过见 [[web-generic-auth-api-signature-method-scope-replay-bypass]]。
- **边界**：服务端若使用服务端下发的 nonce、设备证明（attestation）或把签名与 TLS 客户端证书绑定，单纯复算 visitor_sign 不足以伪造；App-Info 中的其他加密字段需单独逆向。

## 检测与防御

- **服务端**：不要把客户端计算的签名当作身份/设备可信证明；对关键接口使用服务端下发的一次性 nonce/挑战并绑定会话，结合设备证明、风控与行为分析；设备字段只作为辅助信号并做一致性校验。
- **检测**：同一签名被跨设备/跨会话复用；`visitor_sign` 与 `android_id`/`y-device` 组合异常；短时间大量请求且 App-Info 字段变化不符合真实设备；Frida/objection 注入特征（frida-server 端口、进程模块）。
- **客户端加固的边界**：混淆、加固、native 化只能提高逆向成本；Frida/objection 可在运行时读到方法返回值，签名算法只要在客户端执行就能被复现。真正的防护必须落在服务端一次性挑战与授权。
