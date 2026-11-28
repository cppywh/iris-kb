---
id: web-java-rmi-dgc-jrmpclient-direct-readobject-rce
title: RMI DGC 通道反序列化：JDK 8u121 前用 ysoserial JRMPClient 直接向 RMI 端口发 dirty 调用，DGCImpl_Skel readObject 执行 gadget
type: scenario
domain: web
path: web/java/rmi
technique: rmi-dgc-jrmpclient-direct-deserialization
aliases:
- DGC 攻击
- JRMPClient 打 DGC
- DGCImpl_Skel dirty 反序列化
- RMI DGC readObject
- ysoserial JRMPClient
- DGC 租约攻击
tags:
- java
- rmi
- jrmp
- dgc
- deserialization
- ysoserial
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
affected_versions: JDK 8u121 之前（原文标注；8u121 起 JEP290 过滤器生效，DGC 直接反序列化被限制）
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:40:05+08:00'
  notes: 已对照原文与15图核对：原文 DGC 小节标题即「8u121以前」，并给出 ysoserial.exploit.JRMPClient 127.0.0.1 1091 CommonsCollections5 calc 命令；affected_versions=JDK 8u121 之前与原文一致（原文 JEP290 适用范围 8u121/7u131/6u141 也已写入正文/触发条件）。DGCImpl_Skel dirty case 1 的 ObjID[]/long/Lease readObject 与原文代码一致（图13 DGCImpl_Stub.dirty newCall、图15 executeCall readObject 佐证）。已把一句话结论中「clean 分支也反序列化 Lease」的轻微不准确改为 dirty 读 ObjID[]/long/Lease、clean 先 readObject 参数的表述（staging 与 knowledge 同步）。同 JRMP 端点结论由原文直打 1091 端口佐证。dedup：与 registry bind/lookup、JRMPListener payload reexport 卡均不同触发链，force/append 成立。未执行 PoC。
---

## 一句话结论

RMI 运行时除注册中心/业务对象外还在同一 JRMP 端点导出分布式 GC（DGC）的 `DGCImpl`，其 `DGCImpl_Skel#dispatch` 的 dirty（case 1）分支先 `readObject()` 反序列化 ObjID[]、long、`Lease`，clean（case 0）同样先 `readObject()` 参数再处理；在 JDK 8u121（JEP290）之前没有任何过滤器，攻击者直接用 `ysoserial.exploit.JRMPClient <host> <port> <gadget> <cmd>` 向 RMI 端口发一条 dirty 调用，就能在 DGC 反序列化阶段执行任意 gadget，不需要认识任何业务接口、也不需要先前反序列化入口。

## 原理

- **DGC 是 RMI 的内建远程对象**：Java 远程对象被客户端引用时，客户端要向服务端的 DGC 发送租约（dirty/clean）以维持引用。DGC 实现 `DGCImpl` 与注册中心/业务对象一样通过 `UnicastServerRef#oldDispatch` 进入各自的 Skeleton。
- **DGCImpl_Skel 的 readObject 面**：`case 1`（dirty）依次执行 `ObjID[] var7 = (ObjID[]) in.readObject(); long var8 = in.readLong(); Lease var10 = (Lease) in.readObject();`，`case 0`（clean）同样先 `readObject`；这些 `readObject` 发生在业务方法 `dirty()/clean()` 之前，且（JEP290 之前）使用无白名单的原生 `ObjectInputStream`。
- **攻击方式**：`ysoserial.exploit.JRMPClient` 扮演 JRMP 客户端，构造 DGC 的方法号/接口 hash，把 ysoserial gadget（原文 CommonsCollections5）序列化进调用参数发给目标端口；目标 `DGCImpl_Skel` 反序列化参数即触发链。原文命令直接打 RMI 注册端口 `1091`，说明 DGC 与注册中心共用同一 TCP/JRMP 端点。
- **与注册中心入口的区别**：不走 `RegistryImpl_Skel` 的 bind/lookup，不依赖 Registry 的 `checkAccess`，也不需要业务接口签名；只要端口可达、classpath 有 gadget 即可。它与"先传一个 JRMPListener payload 让目标自开端口、再用 JRMPClient 反打"是不同场景（后者需要已有一个反序列化入口，见关联卡）。
- **版本边界**：JEP290 在 8u121/7u131/6u141 起为 RMI 注册中心/DGC 设置 `ObjectInputFilter`（`registryFilter`/`leaseFilter` 白名单），DGC 直接 dirty/clean 反序列化 gadget 被拒；后续版本另有针对 DGC 与 `UnicastRef` 的修补，8u241 之后常规 RMI 反序列化基本封死。

## 触发条件

- 目标 JDK 在 8u121（及 7u131/6u141）之前，RMI 端口（1099 或自定义，DGC 与注册中心共用端点）可从攻击者网络直达。
- 目标 classpath 存在可用 gadget（原文用 CommonsCollections5，需对应 CC 版本与 JDK 限制）。
- 目标未额外配置 JEP290/序列化白名单（该版本默认无）。

## 利用步骤

1. 扫描/确认目标 RMI 端口（常见 1099；原文环境 1091）。
2. 用 ysoserial 生成并发送 DGC dirty 调用：`java -cp ysoserial.jar ysoserial.exploit.JRMPClient 127.0.0.1 1091 CommonsCollections5 "calc.exe"`。
3. 目标 `DGCImpl_Skel#dispatch` case 1 反序列化参数时触发 gadget，命令执行（RMI 无回显，用写文件/反弹 shell 链验证）。
4. 若被过滤器 REJECTED，说明目标在 JEP290 之后，改用后续绕过手法（见关联卡）。

## PoC

```text
# 原文命令：直接向 RMI 端口发 DGC dirty 调用（攻击者本机执行 ysoserial）
java -cp ysoserial.jar ysoserial.exploit.JRMPClient 127.0.0.1 1091 CommonsCollections5 "calc.exe"
```

```java
// DGCImpl_Skel#dispatch 的 dirty 分支（原文摘录，触发点）
case 1:
    ObjectInput in = call.getInputStream();
    ObjID[] ids = (ObjID[]) in.readObject();   // 反序列化 gadget 的位置
    long seq = in.readLong();
    Lease lease = (Lease) in.readObject();
    Lease res = impl.dirty(ids, seq, lease);
```

## 变体与关联

- 需要先有反序列化入口时可投递 `JRMPListener` payload（`ActivationGroupImpl` 自开端口）再 JRMPClient 反打，见 [[web-java-rmi-yso-jrmp-listener-payload-reexport-port]]；本卡是无需前置入口的直接 DGC 打点，版本窗口与触发条件不同。
- JEP290 之后的绕过：lookup + checkAccess 绕过 + JRMP 回连见 [[web-java-rmi-registry-lookup-checkaccess-jrmp-bypass]]；`UnicastRemoteObject`/`RMIServerSocketFactory` 代理绕过见 [[web-java-rmi-jep290-unicastremoteobject-rmiserver-socket-factory-jrmp-bypass]]。
- JRMPListener/ExceptionalReturn 作为二次反序列化回投的机制见 [[web-java-rmi-jrmp-exceptional-return-jndi-jdk21-bypass]]、[[web-java-deser-jrmpclient-unicastref-jackson1]]。
- 源码审计视角的 RMI sink 地图见 [[code-analysis-source-audit-java-rmi-jrmp-deserialization-sink-map]]。

## 检测与防御

- 检测：RMI 端口上捕获 JRMP 流量（magic `0x4a524d49`）并出现 DGC 方法号/接口 hash 的调用；反序列化异常栈中出现 `DGCImpl_Skel`、`AnnotationInvocationHandler`、`TiedMapEntry` 等；JDK 日志中 `ObjectInputFilter REJECTED`。
- 防御：升级到 8u121+（JEP290 默认过滤器）并配置 `jdk.serialFilter` 白名单；不要把 RMI 端口暴露到不可信网络（防火墙 ACL/仅内网）；移除 classpath 中不必要的 gadget 库；后续版本升级到 8u241+ 封堵已知绕过。
