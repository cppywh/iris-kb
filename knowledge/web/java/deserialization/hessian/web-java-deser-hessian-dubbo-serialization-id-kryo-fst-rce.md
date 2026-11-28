---
id: web-java-deser-hessian-dubbo-serialization-id-kryo-fst-rce
title: Dubbo 协议序列化 ID 篡改（CVE-2021-25641）：5 bit 标志改成 Kryo/FST，Map 反序列化经 Fastjson JSONObject.toString 触发 TemplatesImpl
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: dubbo-serialization-id-kryo-fst-deserialization
aliases:
- CVE-2021-25641
- Dubbo Kryo 反序列化
- Dubbo FST 反序列化
- Dubbo 序列化 ID
- 0x40 标志位
tags:
- java
- dubbo
- kryo
- fst
- fastjson
- deserialization
- rce
- cve
cve:
- CVE-2021-25641
severity: critical
confidence: high
status: verified
affected_versions: Dubbo 2.7.0–2.7.8、2.6.0–2.6.9、所有 2.5.x；dubbo-common <=2.7.3（原文影响版本；作者实测 2.7.9/2.7.10 允许 Kryo/FST 时仍可触发）
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V842
  verified_at: '2026-11-16T03:29:23+08:00'
  notes: 已对照原文与49张图核对；序列化ID 5bit(图22)、8=Kryo/9=FST映射(图23)、dubbo-common 2.7.3含kryo4.0.1/kryo-serializers0.42/fst2.48-jdk-6(图27)而2.7.4.1移除(图28)、fastjson1.2.46、作者实测2.7.9/2.7.10可用均一致；PoC未执行
---

## 一句话结论

Dubbo 协议头的第 3 字节包含 5 bit 序列化 ID，默认是 hessian2(2)，但 provider 的 classpath 上若存在 Kryo(8) 或 FST(9) 序列化扩展，攻击者把序列化 ID 改成 8/9（同时设置 0x40 标志位）后，provider 就会用 Kryo/FST 反序列化请求体；Kryo/FST 的 MapSerializer 在读 map 时执行 `map.put`，触发 hashCode/equals，用 `HotSwappableTargetSource` + `XString` 引出 Fastjson `JSONObject.toString`，最终 `TemplatesImpl.getOutputProperties` 加载并执行恶意字节码。

## 原理

- Dubbo 协议头：magic `0xdabb`，第 3 字节为请求/序列化标志，其中低 5 bit 是序列化 ID；默认 hessian2 对应 2。原文通过把该字节改为 `0x80 | 8 | 0x40`（Kryo）或 `0x80 | 9 | 0x40`（FST）来切换序列化方式。
- `getSerializationById` 的映射表包含：2 Hessian2、3 Java、4 CompactedJava、6 FastJson、7 NativeJava、8 Kryo、9 FST、10 Hessian2、11 Avro、12 Protostuff 等；只要对应扩展可用，provider 就会按请求头选择反序列化器。
- dubbo-common 2.7.3 的依赖里包含 `com.esotericsoftware:kryo:4.0.1`、`de.javakaffee:kryo-serializers:0.42`、`de.ruedigermoeller:fst:2.48-jdk-6` 以及 `fastjson:1.2.46`；2.7.4.1 中这些 Kryo/FST 序列化包被移除（需要自行引入）。因此漏洞是否可用取决于服务端是否允许 Kryo/FST 序列化方式。
- 利用链：Kryo/FST 反序列化 Map 时调用 `map.put(key, value)` → `HashMap.putVal` 触发 key 的 hashCode/equals → `HotSwappableTargetSource.equals` 比较目标对象 → `XString.equals` 对传入对象调用 `toString()` → Fastjson `JSONObject.toString()` → `JSONSerializer` 遍历绑定的 `TemplatesImpl` 并调用 getter `getOutputProperties` → 触发 `defineClass`/静态初始化执行命令。
- 原文调用栈（FST/Kryo 两条）均显示 `DecodeableRpcInvocation.decode` → `FstObjectInput/KryoObjectInput.readObject` → `MapSerializer` → `HashMap.put` → `XString.equals` → `JSONObject.toString` → `TemplatesImpl.getOutputProperties`，说明不经过 `CVE-2020-1948` 的参数类型检查（该方法补丁无法拦截 Kryo/FST 通道）。

## 触发条件

- Dubbo 2.7.0–2.7.8、2.6.0–2.6.9 或 2.5.x；或服务端自行引入了 Kryo/FST 序列化扩展（作者实测 2.7.9/2.7.10 仍可触发）。
- Provider 使用 dubbo 原生协议，端口可达，且允许 Kryo 或 FST 序列化方式。
- classpath 存在 fastjson（如 dubbo-common 自带的 1.2.46）及可用的 TemplatesImpl/Fastjson 触发链。
- 攻击者能向 provider 发送原始 TCP 数据。

## 利用步骤

1. 确认目标 Dubbo 服务端口（默认 20880）与响应协议头。
2. 构造 Dubbo 请求头：magic `0xdabb`，`header[2] = 0x80 | 8 | 0x40`（Kryo）或 `0x80 | 9 | 0x40`（FST）。
3. 用 `KryoObjectOutput`/`FstObjectOutput` 依次写入版本、服务名、服务版本、方法名、参数类型描述，然后写入恶意 map。
4. 服务端用对应序列化器反序列化 map，触发 `map.put` → `toString` → `TemplatesImpl`，执行命令。
5. 若 Kryo/FST 不可用，退回 hessian2 通道（CVE-2020-1948 系列）或泛化调用通道。

## PoC

```java
// 关键头构造（原文 FSTTest）
switch (SerType) {
    case "FST":
        objectOutput = new FstObjectOutput(baos);
        header[2] = (byte) ((byte) 0x80 | (byte) 9 | (byte) 0x40);
        break;
    case "Kyro":
    default:
        objectOutput = new KryoObjectOutput(baos);
        header[2] = (byte) ((byte) 0x80 | (byte) 8 | (byte) 0x40);
        break;
}
objectOutput.writeUTF("2.0.2");
objectOutput.writeUTF("org.apache.dubbo.samples.basic.api.DemoService");
objectOutput.writeUTF("0.0.0");
objectOutput.writeUTF("sayHello");
objectOutput.writeUTF("Ljava/lang/String;");
objectOutput.writeObject(getGadgetsObj("calc"));   // JSONObject(TemplatesImpl) 包进 HotSwappableTargetSource/XString map
objectOutput.writeObject(null);
```

```java
// gadget 组合（节选）
JSONObject jo = new JSONObject();
jo.put("oops", Utils.createTemplatesImpl(cmd));
XString x = new XString("HEYO");
return Utils.makeMap(new HotSwappableTargetSource(jo), new HotSwappableTargetSource(x));
```

## 变体与关联

- 序列化方式维度：任何服务端允许的非 hessian2 序列化扩展（Kryo/FST/FastJson/NativeJava 等）都可能成为入口；关键是攻击者能否在协议头中选择它。
- 链维度：Fastjson `JSONObject` + `TemplatesImpl` 的组合也可换成其它 toString/getter gadget；XString `equals` 触发 `toString` 是通用桥。
- 关联：[[web-java-deser-hessian-dubbo-provider-argument-deserialization-rce]]（hessian2 参数反序列化）、[[web-java-deser-hessian-dubbo-generic-filter-realize-deserialization]]（泛化调用入口）、[[web-java-deser-fastjson-xstring-hotswappable-tostring-waf-bypass]]（XString/HotSwappable 触发 toString 的通用链）、[[web-java-deser-hessian-dubbo-cve-2022-39198-xstring-jsonobject-unixprint-getter]]（同族 XString/JSONObject 链）。

## 检测与防御

- 检测：Dubbo 请求头序列化 ID 不等于 2（或目标配置的预期值）且带 0x40 标志；服务端出现 Kryo/FST 反序列化栈；Fastjson `TemplatesImpl.getOutputProperties` 调用栈；随后出现命令执行/JNDI 外连。
- 修复：升级 Dubbo/dubbo-common（2.7.4.1 起移除 Kryo/FST 序列化包；后续版本修复分配逻辑）；只启用业务需要的序列化方式并禁用 Kryo/FST。
- 加固：配置 Dubbo 反序列化类白名单与序列化方式白名单；不把 Dubbo 端口暴露到不可信网络；及时升级 fastjson 并限制其 autoType；反序列化入口加 ObjectInputFilter。
