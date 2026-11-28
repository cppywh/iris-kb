---
id: code-analysis-source-audit-java-rmi-jrmp-deserialization-sink-map
title: Java RMI/JRMP 源码审计：从 createRegistry/exportObject 到 dispatch，定位客户端与服务端反序列化 sink
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: java-rmi-jrmp-source-audit-deserialization-sinks
aliases:
- RMI 源码审计
- JRMP 反序列化点
- RegistryImpl_Skel.dispatch
- UnicastRef.unmarshalValue
- ConnectionOutputStream replaceObject
- RMI 攻击面
tags:
- java
- rmi
- jrmp
- deserialization
- source-audit
- sink
- jmx
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V750
  verified_at: '2026-11-14T11:57:04+08:00'
  notes: 已对照原文与 4 张截图核对：Wireshark JRMP magic 0x4a524d49/version 2/StreamProtocol 0x4b（img01）、writeObject→writeObject0（img02）、replaceObject 返回 Proxy[rmiObject,RemoteObjectInvocationHandler]（img03）、MarshalOutputStream.replaceObject 源码（img04）均一致；5 处 sink（服务端 RegistryImpl_Skel.dispatch、UnicastRef.unmarshalValue；客户端 executeCall ExceptionalReturn、RegistryImpl_Stub.lookup 返回值、UnicastRef.unmarshalValue 返回值）与原文总结一致；4905912898345647071L 接口 hash、DGC useCodebaseOnly、端口复用、getRegistry 只建 Stub 均与原文一致，无夸大。已修正一句话结论中 UnicastRemoteObject.exportObject 误串 RegistryImpl.setup 的表述。dedup：top 候选均为具体利用链卡（registry-lookup-checkaccess-jrmp-bypass 等），角度为源码审计 sink 地图，非重复。原文未标注受影响版本，versions 不设。未验证点：未按原文调试复现调用链。
---

## 一句话结论

审计 Java RMI 反序列化面时，可沿两条主线还原调用链：服务端 `LocateRegistry.createRegistry → RegistryImpl.setup` 或 `UnicastRemoteObject.exportObject`，之后都汇入 `UnicastServerRef.exportObject → Util.createProxy/ObjectTable → TCPTransport.listen → ConnectionHandler.run0(JRMP 握手) → handleMessages → serviceCall → UnicastServerRef.dispatch → RegistryImpl_Skel.dispatch`，客户端 `LocateRegistry.getRegistry → RegistryImpl_Stub.lookup → UnicastRef.newCall/invoke → StreamRemoteCall.executeCall`；由此可枚举出服务端两处、客户端三处 `readObject` 反序列化 sink，并理解 lookup 返回的为何是 Stub、多个远程对象为何共用端口等关键行为。

## 原理

- **对象图与导出**：`createRegistry(port)` 内部 `new RegistryImpl(port)`，创建 `LiveRef(TCPEndpoint.getLocalEndpoint(port))` 与 `UnicastServerRef`，`setup` 再 `exportObject`；`Util.createProxy` 先检查实现类是否继承 `Remote` 接口，存在 `_Stub` 类则反射实例化（如 `RegistryImpl_Stub`），否则 `Proxy.newProxyInstance(..., RemoteObjectInvocationHandler)`；存在 `_Skel` 时同样创建 Skeleton。远程对象实现、ref、stub 被封装为 `Target` 存入静态 `ObjectTable.objTable`。`TCPTransport.exportObject` 调 `listen()` 建 ServerSocket 并起 AcceptLoop；端口为 0 时系统随机分配。
- **端口复用**：`TCPEndpoint.getLocalEndpoint` 用静态 `localEndpoints` 按端口缓存 Endpoint；同一 host 下多次创建远程对象复用同一 Endpoint/Transport，因此多个远程对象监听同一端口（端口由首个对象决定）。
- **客户端只建 Stub**：`getRegistry(host,port)` 不发起网络请求，仅构造 `LiveRef/TCPEndpoint` 与 `UnicastRef` 并 `Util.createProxy` 返回 `RegistryImpl_Stub`；真正交互发生在 `lookup/bind` 等调用时。
- **JRMP 协议**：客户端 `StreamRemoteCall` 握手包字段为 magic `0x4a524d49`（"JRMI"）、version `2`、protocol（`StreamProtocol=0x4b`）；服务端 `ConnectionHandler.run0` 依次 `readInt/readShort/readByte` 解析，`StreamProtocol` 分支回 `ProtocolAck`（含 host/port）并进入 `handleMessages`；`Call` 操作创建 `StreamRemoteCall` 交 `serviceCall`，按对象 id 从 `ObjectTable` 取 `Target`，用 `UnicastServerRef.dispatch` 分发。
- **Skel 与 hash 校验**：`UnicastServerRef.dispatch` 若存在 skel 走 `oldDispatch`，读取接口 hash（`readLong`）；`RegistryImpl_Skel.dispatch` 先比对 `4905912898345647071L`，不匹配抛 `SkeletonMismatchException`——构造 registry 反序列化 payload 时必须满足该接口 hash。DGC skel 还会调用 `useCodebaseOnly()` 收窄 codebase。
- **返回值为何是 Stub**：服务端把 lookup 结果 `writeObject` 时，`ConnectionOutputStream`/`MarshalOutputStream.replaceObject` 对 `Remote` 且非 `RemoteStub` 的对象查 `ObjectTable.getTarget(obj).getStub()` 并替换为代理对象（调试可见 `replaceObject` 返回 `Proxy[...,RemoteObjectInvocationHandler]`），客户端因此永远拿到 Stub；该 replace 机制也是理解/构造恶意 Registry 返回值行为的关键。
- **反序列化 sink 清单**：
  - 服务端：`RegistryImpl_Skel.dispatch` 读取查询/绑定/解绑参数对象（如 lookup 的 String 名、bind 的 Remote 对象）；`UnicastRef.unmarshalValue` 读取远程方法参数。
  - 客户端：`StreamRemoteCall.executeCall` 处理 `ExceptionalReturn` 时 `readObject` 异常对象；`RegistryImpl_Stub.lookup` 读取服务端返回的代理对象；`UnicastRef.unmarshalValue` 读取远程方法返回值。
- **为什么是攻击面**：RMI 传输完全依赖 Java 序列化且默认无类型过滤，任何一方能控制对端反序列化的字节流（恶意 registry 打客户端、客户端打 registry/远程对象）即可触发 gadget；具体利用链见库内既有 RMI 卡。

## 触发条件

- 审计目标使用 Java RMI/JMX（`LocateRegistry`、`UnicastRemoteObject`、`Naming.bind/rebind`、JMX Connector Server 等）并暴露 JRMP 端口（默认 1099 或随机端口）。
- 攻击方能访问 registry 或远程对象端口，并能构造满足接口 hash 的序列化数据。
- 目标 JDK 未启用 JEP 290 反序列化过滤器、`useCodebaseOnly` 等缓解，或存在可用 gadget。

## 审计步骤

1. 搜索 `createRegistry`、`UnicastRemoteObject`、`Naming.bind/rebind`、`LocateRegistry.getRegistry` 定位 RMI 服务端/客户端代码与端口来源（固定或 `port=0` 随机）。
2. 记录导出对象与 `_Stub/_Skel` 是否存在、远程接口方法签名（参数/返回值是否可被序列化控制）。
3. 按上文两条调用链在反编译代码中定位 5 处 sink（服务端 2、客户端 3），确认 `readObject` 前的校验（接口 hash、codebase、过滤器）。
4. 检查 `java.rmi.server.codebase`、`useCodebaseOnly`、SecurityManager/JEP290 配置，判断 codebase 类加载与过滤器绕过的可能性。
5. 结合库内利用卡验证（registry bind/rebind、远程方法参数、恶意 registry 打客户端、JRMPListener 反制等）。

## PoC

原文验证方式（无 exploit PoC，属源码分析）：

```text
# Wireshark 抓取 JRMP 握手（registry 1099）
Frame: Java RMI
  Magic: 0x4a524d49
  Version: 2
  Protocol: StreamProtocol (0x4b)
后续包：ProtocolAck（含 host/port）→ Call → ReturnData
```

```text
# 调试证据：服务端 writeObject 时替换为 Stub
ConnectionOutputStream.replaceObject(obj)
  obj = rmiObjectImpl[UnicastServerRef ...]
  rep = Proxy[rmiObject, RemoteObjectInvocationHandler]   # ObjectTable.getTarget(obj).getStub()
```

## 变体与关联

- 服务端 registry 利用：[[web-java-rmi-registry-bind-rebind-deserialization]]；远程方法参数：[[web-java-rmi-remote-method-object-param-deserialization]]。
- 客户端侧：[[web-java-rmi-jrmp-exceptional-return-jndi-jdk21-bypass]]（ExceptionalReturn 反序列化）、[[web-java-rmi-registry-lookup-checkaccess-jrmp-bypass]]（lookup 绕过 checkAccess 引到 JRMPListener）。
- 周边：[[web-java-rmi-codebase-remote-class-loading]]（codebase 类加载）、[[web-java-rmi-yso-jrmp-listener-payload-reexport-port]]、[[web-java-rmi-jrmp-listener-fake-registry-scanner-counterattack]]、[[web-java-rmi-jmx-mlet-remote-mbean-load-rce]]。
- 版本差异：JRMP 握手字段、`RegistryImpl_Skel` 接口 hash、DGC 的 `useCodebaseOnly` 行为在不同 JDK 版本可能变化，审计时以目标 JDK 源码为准。

## 检测与防御

- 禁用/限制 RMI、JMX、DGC 端口暴露，registry 与管理端口不对不可信网络开放。
- 启用 JEP 290 反序列化过滤器（`ObjectInputFilter`）、保持 `useCodebaseOnly=true`、升级 JDK 与依赖、移除不必要 gadget。
- 检测：JRMP 流量中的 `0x4a524d49` magic、异常远程调用（接口 hash 不匹配、异常返回对象、罕见序列化类型）、对 registry 的 bind/rebind/lookup 异常序列；结合 RASP/Agent 监控 `readObject` 调用栈。
