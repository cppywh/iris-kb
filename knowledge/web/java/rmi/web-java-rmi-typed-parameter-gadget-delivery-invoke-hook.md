---
id: web-java-rmi-typed-parameter-gadget-delivery-invoke-hook
title: RMI 固定类型参数的 gadget 投递：javaagent/Javassist/网络代理 hook invokeRemoteMethod 替换实参，保留原 Method Hash 打服务端参数 readObject
type: scenario
domain: web
path: web/java/rmi
technique: rmi-typed-param-gadget-delivery-invoke-hook
aliases:
- RMI 参数类型绕过
- Method Hash 绕过
- invokeRemoteMethod hook
- javaagent 打 RMI
- RemoteObjectInvocationHandler 工具
- Afant1 RMI
- RMI String 参数传 gadget
- 修改已序列化对象
tags:
- java
- rmi
- deserialization
- method-hash
- javaagent
- javassist
- gadget
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:40:09+08:00'
  notes: 已对照原文与15图核对：原文「绕过Object」节说明非基本类型参数走 unmarshalValue→readObject、改接口参数类型会 Method Hash 报错、afanti 的四种方式（改源码/调试器 hook/Javassist/网络代理改序列化对象）、工具 Afant1/RemoteObjectInvocationHandler、-javaagent:rasp-1.0-SNAPSHOT.jar、URLDNS 换 CC6、hook InvokeRemoteMethod 强制改参数，卡片逐项一致；CC6 代码为 commons-collections4 版本与原文 import 一致。原文该节环境标注 jdk 8u66 属目标环境版本，未设 affected_versions 正确。dedup：与 Object 参数直传卡、RMI sink 源码审计卡不同场景，append 成立。未执行 PoC。
---

## 一句话结论

RMI 服务端对非基本类型参数一律先 `readObject()` 再强转，反序列化本身与接口声明的参数类型无关；但客户端 stub 的静态类型不允许把 gadget 直接当作 `String`/具体类型实参传入，且改接口参数类型会同时改变 Method Hash 导致服务端找不到方法。攻击者可以在客户端侧用 javaagent（hook `RemoteObjectInvocationHandler#invokeRemoteMethod`/`UnicastRef#invoke`）、Javassist 改字节码、调试器或网络代理替换实参/改写已序列化流，在保留原方法签名与 Method Hash 的前提下把任意 gadget 送进服务端参数反序列化点。

## 原理

- **服务端只看"非基本类型就 readObject"**：`UnicastServerRef#unmarshalValue` 对基本类型走 `readInt/readLong` 等，对其它任何类型直接 `readObject()`，之后把结果交给方法反射调用时才做类型匹配。因此服务端是否会被反序列化攻击，取决于参数在传送流里是什么对象，而不是接口声明。
- **客户端限制来自方法签名与 Method Hash**：RMI 调用以 `getMethodHash(method)`（由方法名+参数类型计算）在服务端定位方法。若简单粗暴把客户端接口参数从 `String` 改成 `Object`，hash 随之变化，服务端抛 `NoSuchMethodException`，根本走不到参数 `readObject`；所以必须在保持原 hash 的前提下替换"实际写入流的对象"。
- **可 hook 的位置**：客户端代理方法最终进入 `RemoteObjectInvocationHandler#invokeRemoteMethod` 并调用 `UnicastRef#invoke(proxy, method, args, hash)`，随后 `marshalValue` 逐个 `writeObject(args[i])`。在这两层之间替换 `args` 元素，即可让 hash/方法名保持原样而序列化内容变成 gadget。
- **原文归纳的四种做法**：1) 修改 RMI 源码；2) 调试器 hook 客户端程序；3) 用 Javassist 改字节码；4) 用网络代理修改已经序列化的对象。原文采用 javaagent：以 `-javaagent:rasp-1.0-SNAPSHOT.jar` 挂载，hook `InvokeRemoteMethod` 强制替换参数值，工具为 `Afant1/RemoteObjectInvocationHandler`，把工具内置的 URLDNS 链换成 CommonsCollections6 链（源码给出 CCD 版本 CC6 类）。
- **适用面**：任何参数非 `Object` 但会经历 RMI 服务端反序列化的远程方法；服务端有 gadget、端口可达即可。它解决的是"参数类型不匹配"这一投递障碍，不改变服务端 sink 本身。

## 触发条件

- 目标 RMI 服务暴露远程方法（参数为 String/Map 等具体类型），服务端在参数处理阶段会 `readObject`（几乎所有 RMI 方法都满足）。
- 目标 classpath 存在可用 gadget；RMI 端口可达、可 look up 到对象。
- 攻击者能在客户端进程挂 javaagent/改字节码，或能在网络路径上改写序列化流（中间人/代理场景）。
- 目标未启用能拦截该 gadget 的序列化过滤器（JEP290 白名单对业务服务默认可能为空，需实测）。

## 利用步骤

1. 枚举目标 RMI 服务与远程对象、方法签名（`rmg`/`BaRMIe`/源码审计），确认方法名与参数个数（用于保留原 Method Hash）。
2. 用 ysoserial/手写代码准备 gadget（原文 CC6，命令 `calc.exe`）。
3. 启动带 hook 的客户端：把 agent 注入目标客户端进程，hook `RemoteObjectInvocationHandler#invokeRemoteMethod`（或 `UnicastRef#invoke`），在发送前把实参数组替换为 gadget 对象；VM 参数：`-javaagent:E:\windows\download\rasp-1.0-SNAPSHOT.jar`。
4. 正常调用原方法（参数按原类型传入即可，hook 会替换），服务端按原 hash 找到方法后 `readObject` 参数触发 gadget。
5. 网络代理路线：拦截客户端发出的 JRMP 流，定位方法参数序列化段，把原参数对象字节替换为 gadget 序列化字节（长度字段按 RMI 流格式修正）。

## PoC

```text
# 原文客户端启动方式（agent 内 hook InvokeRemoteMethod 替换参数）
java -javaagent:E:\windows\download\rasp-1.0-SNAPSHOT.jar -cp ... org.zzlearn_test.RMI.RMIClient
```

```java
// 原文 agent 中用于替换的 CC6 链（commons-collections4 版本，需 Reflections.setFieldValue 辅助类）
Transformer[] transformers = new Transformer[]{
    new ConstantTransformer(Runtime.class),
    new InvokerTransformer("getMethod", new Class[]{String.class, Class[].class}, new Object[]{"getRuntime", new Class[0]}),
    new InvokerTransformer("invoke", new Class[]{Object.class, Object[].class}, new Object[]{null, new Object[0]}),
    new InvokerTransformer("exec", new Class[]{String.class}, new String[]{"calc.exe"}),
    new ConstantTransformer(1)};
Transformer chain = new ChainedTransformer(transformers);
Map lazyMap = LazyMap.lazyMap(new HashMap(), chain);
TiedMapEntry tme = new TiedMapEntry(lazyMap, "x");
HashSet set = new HashSet(1);
set.add("test");
// 反射把 HashSet 内部 HashMap 的 key 换成 tme（原文用 Reflections 工具类）
```

## 变体与关联

- 参数本身就是 `Object`/宽类型时无需本卡手法，直接传 gadget，见 [[web-java-rmi-remote-method-object-param-deserialization]]。
- 该投递手法与具体 sink 无关：注册中心 bind/rebind 的 Remote 参数、lookup 的 String 参数（BaRMIe 自构字节流）都可用同样思路绕过类型约束，见 [[web-java-rmi-registry-bind-rebind-deserialization]]、[[web-java-rmi-registry-lookup-checkaccess-jrmp-bypass]]。
- JEP290 之后若参数面仍可用而常规 gadget 被过滤器拒绝，可改走白名单类二次反序列化，见 [[web-java-rmi-jep290-unicastremoteobject-rmiserver-socket-factory-jrmp-bypass]]。

## 检测与防御

- 检测：客户端侧出现 `-javaagent` 加载未知 agent 后发起 RMI 调用；JRMP 流中方法 hash 正常但参数对象类型与接口签名不符（解析到的类名是 `AnnotationInvocationHandler`、`TiedMapEntry` 等而非声明类型）；服务端 `ClassCastException` 前的反序列化告警。
- 防御：RMI 服务不暴露不可信网络；接口参数避免 `Object`/宽类型并配合 JEP290 白名单；服务端配置 `jdk.serialFilter` 拒绝业务不需要的 gadget 类；监控异常 agent 加载与 RMI 客户端进程行为。
