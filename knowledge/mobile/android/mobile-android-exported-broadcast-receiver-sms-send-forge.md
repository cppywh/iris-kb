---
id: mobile-android-exported-broadcast-receiver-sms-send-forge
title: 导出 BroadcastReceiver 消息伪造：SOCIAL_SMS 广播经 extras 控制号码与正文，驱动应用向任意号码发送短信
type: scenario
domain: mobile
path: mobile/android
technique: android-exported-broadcast-receiver-sms-forge
aliases:
- 导出广播接收器消息伪造
- BroadcastReceiver 任意短信
- SOCIAL_SMS 广播
- SendSMSNowReceiver
- app.broadcast.send
- 恶意广播
tags:
- android
- broadcast-receiver
- exported-component
- sms
- intent-forging
- component-exposure
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:31:42+08:00'
  notes: 已对照原文与全部54张截图核对：manifest 第48-51行 receiver SendSMSNowReceiver 仅绑 SOCIAL_SMS action、无 permission（targetSdkVersion 15 默认导出）；img52 反编译源码 bundle.getString(phoneNumber/message) → SmsManager.sendTextMessage 与卡内 PoC 逐字一致；img54 app.broadcast.send 携带 13800000000/test 后应用 Toast Your text message has been sent!，与卡内验证步骤一致；img29 attacksurface 显示 1 broadcast receivers exported。修正一处表述：Android 8+ 隐式广播限制下仅靠已安装恶意 App 发送不能命中清单接收器，需 setPackage 定向/显式组件。未验证点：未在本机复跑 drozer；FourGoats 1.0 为练习样本，原文未标受影响版本，未设 affected_versions。
---

## 一句话结论

应用静态注册的 BroadcastReceiver 若被导出且没有权限或调用者校验，攻击者可发送带指定 action 与 extras 的广播，接收器把 extras 里的 `phoneNumber`、`message` 原样交给 `SmsManager.sendTextMessage`，以受害者手机的号码与短信权限向任意号码发送任意内容的短信。

## 原理

- **广播是全局 IPC 通道**：通过 `AndroidManifest.xml` 的 `<receiver>` + `<intent-filter>` 静态注册的接收器（旧 targetSdk 下默认导出；Android 12+ 要求显式 `android:exported`），若无 `android:permission`，任何应用都能构造匹配 action 的 Intent 并投递。action 只做路由匹配，不构成发送者认证。
- **extras 被当作可信内部数据**：FourGoats 示例中 `SendSMSNowReceiver.onReceive` 直接读取 `arg1.getExtras()` 的 `phoneNumber` 与 `message` 两个字符串，调用 `SmsManager.getDefault().sendTextMessage(phoneNumber, null, message, null, null)`。攻击者因此同时控制收信号码与短信正文。
- **为什么危害成立**：短信发送者是受害者手机号（应用持有 `SEND_SMS` 权限），接收方可信该号码；攻击者可借此发诈骗/钓鱼短信给受害者的联系人，或向高资费号码发送短信造成扣费，也可批量刷短信。整个链路不需要受害者任何交互，只需设备上装有该应用且攻击者能投递广播（恶意 App、drozer/ADB）。
- **投递条件变化**：Android 8.0 起对清单声明的隐式广播有限制，需向目标包定向（`intent.setPackage(pkg)`）或用显式 ComponentName 投递才能稳定命中；Android 12+ 需接收器显式 `exported="true"`，Android 14 起动态注册接收器需声明 `RECEIVER_EXPORTED/RECEIVER_NOT_EXPORTED`。原文在旧版模拟器（MuMu，Android 6/7）验证，包含这些前提。

## 触发条件

- 目标应用存在导出的 BroadcastReceiver（静态注册含 intent-filter 且无 android:permission；或动态注册未做权限/来源校验）。
- 接收器把外部可控的 Intent extras 传入敏感 sink（如 `SmsManager.sendTextMessage`、`startService`、文件写入）。
- 应用持有对应权限（本例 `android.permission.SEND_SMS`，旧版 Android 安装即授予）。
- 攻击者可向目标应用投递广播：同设备安装恶意 App，或具备 ADB/drozer 调试通道。
- 系统版本允许该广播投递（必要时显式指定目标包）。

## 利用步骤

1. 反编译 APK（jadx/apktool），检查 `AndroidManifest.xml` 中导出的 `<receiver>` 及其 `<intent-filter>` action（本例 action 为 `org.owasp.goatdroid.fourgoats.SOCIAL_SMS`）。
2. 用 drozer 确认攻击面与接收器信息：
   `run app.package.attacksurface org.owasp.goatdroid.fourgoats`（可见 1 broadcast receivers exported）；
   `run app.broadcast.info -a org.owasp.goatdroid.fourgoats`。
3. 审计 `onReceive` 代码，确认 extras 键名与敏感操作（本例 `phoneNumber`、`message` → `sendTextMessage`）。
4. 构造并发送广播：
   `run app.broadcast.send --action org.owasp.goatdroid.fourgoats.SOCIAL_SMS --extra string phoneNumber 13800000000 --extra string message test`
5. 校验：应用弹出自身 Toast（原文截图 `Your text message has been sent!`），并在短信记录/目标号码侧确认短信由受害者手机发出。
6. 扩大利用：替换为高资费号码或受害者联系人的号码，批量发送钓鱼短信。

## PoC

Drozer 命令（原文实测）：

```bash
dz> run app.broadcast.send --action org.owasp.goatdroid.fourgoats.SOCIAL_SMS \
      --extra string phoneNumber 13800000000 --extra string message test
```

恶意 App 内等价投递：

```java
Intent i = new Intent("org.owasp.goatdroid.fourgoats.SOCIAL_SMS");
i.putExtra("phoneNumber", "13800000000");
i.putExtra("message", "test");
i.setPackage("org.owasp.goatdroid.fourgoats");   // Android 8+ 定向投递，确保命中清单接收器
sendBroadcast(i);
```

接收器侧脆弱实现（原文反编译所得，节选最小复现）：

```java
public void onReceive(Context arg0, Intent arg1) {
    SmsManager sms = SmsManager.getDefault();
    Bundle bundle = arg1.getExtras();
    sms.sendTextMessage(bundle.getString("phoneNumber"), null,
                        bundle.getString("message"), null, null);
}
```

## 变体与关联

- **敏感信息泄露变体**：隐式广播未指定接收者，恶意应用注册同 action 接收器即可嗅探广播中的敏感数据（原文在漏洞表中列出但未给 PoC）。
- **动态注册变体**：`Context.registerReceiver()` 动态注册若未加权限，同样可被外部广播触发；Android 14 起需显式声明导出标志。
- **DoS 变体**：畸形 extras 触发接收器崩溃——属于拒绝服务，按库规则不单独收录。
- **关联**：[[mobile-android-exported-activity-unauth-changepassword-phishing]]（同类组件导出面，Activity 方向）、[[mobile-android-content-provider-projection-sql-injection-sqlite-master]]、[[mobile-android-content-provider-path-traversal-file-read-db-download]]（同属四大组件边界失守，Provider 方向）。
- **边界**：接收器加了自定义/signature 权限、`android:exported="false"`、onReceive 校验发送者包名/签名或使用 `LocalBroadcastManager` 时该链失效；Android 8+ 隐式广播限制下需定向投递或改用显式 Intent。

## 检测与防御

- **防御**：不需要外部触发的接收器设 `android:exported="false"`；需要接收外部广播时加 signature 级 `android:permission`；对 extras 做来源与内容校验，敏感操作（发短信、启动服务、写文件）只在内部显式 Intent 中使用。
- **加固**：用 `LocalBroadcastManager`/显式 Intent 传内部消息；发送方校验（检查 calling UID/包名、使用 `PendingIntent` 或签名权限）；对短信类高权限 API 增加二次确认。
- **检测**：Manifest 中无权限的导出 Receiver；Drozer `app.broadcast.info`/`app.package.attacksurface` 报告导出接收器；应用申请 `SEND_SMS` 且存在导出 Receiver；设备短时间内出现异常短信发送记录或高资费号码。
