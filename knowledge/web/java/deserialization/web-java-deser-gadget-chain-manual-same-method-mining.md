---
id: web-java-deser-gadget-chain-manual-same-method-mining
title: Java 反序列化 gadget 链手工挖掘：从 readObject 入口按「同名不同类方法」逐段反查，再按版本修复点换桥接段得到 CC1/CC6/CC3
type: scenario
domain: web
path: web/java/deserialization
technique: java-deser-manual-gadget-chain-same-method-mining
aliases:
- Java 反序列化链挖掘思路
- 同名不同类方法桥接
- gadget 链手工挖掘
- Commons Collections 链发现方法
- readObject 入口挖掘
- Alt+F7 找调用链
tags:
- java
- deserialization
- gadget
- commons-collections
- methodology
- code-audit
- readobject
- transformer
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V738
  verified_at: '2026-11-14T07:45:52+08:00'
  notes: 已对照原文全文与 61 张截图核对：Transformer 接口 14 个实现、Invoker/Chained/ConstantTransformer 源码、TransformedMap.decorate/checkSetValue→AbstractInputCheckedMapDecorator.MapEntry.setValue→AnnotationInvocationHandler.readObject 反查路径、Target.class 的 value 键、LazyMap.get、TiedMapEntry.hashCode/getValue、HashMap.put/readObject 的 hash 触发、8u71 readObject 修复（局部 LinkedHashMap、不再 setValue）、TemplatesImpl.newTransformer→getTransletInstance→defineTransletClasses→defineClass 及 _name/_class/_tfactory/AbstractTranslet 条件均与截图一致；CC1/CC6/CC3 具体链已由既有卡覆盖且均存在，MapBackedSet 属原文未证明半链故未建卡，跳过合理。已将 CC1 触发段的版本表述由『约 8u65 及更早』修正为『原文在 8u65 验证，8u71 修复后失效』。未复跑 PoC。
---

## 一句话结论

手工挖 Java 反序列化 gadget 链的通用套路是：把 `readObject()` 当作「反序列化时必然被调用、但代码不可控」的入口，寻找**同名不同类方法**作为桥——入口类调用的某个方法名，在攻击者可控的另一个类里有危险实现；沿「入口 → 桥接方法 → 危险 sink」逐段反查（接口实现类、`Object` 的 `toString/hashCode/equals`、常见 `get/set`），再用 `ConstantTransformer` 解决参数不可控、用 `ChainedTransformer` 把反射调用串成可序列化链。CC1 用 `TransformedMap.setValue→Transformer.transform→InvokerTransformer→Runtime.exec`，CC6 在 JDK 8u71 修复 CC1 后保留 `LazyMap.get` 换 `TiedMapEntry.hashCode+HashMap.readObject` 触发，CC3 换 `TemplatesImpl.newTransformer→defineClass` 做动态类加载——三条链是同一套挖掘方法在不同约束下的产物。

## 原理

- **入口为什么是 readObject**：`ObjectInputStream.readObject()` 反序列化时会自动调用被反序列化类自己的 `readObject`（若重写）。攻击者不能控制 `readObject` 的代码，但能构造完整的对象图与字段，因此只要 `readObject` 内部调用了某个可被替换实现的方法（虚调用/接口调用），攻击者就能通过改变对象实例把控制流导向自己的实现。
- **桥接单位是「同名方法」而不是某个具体类**：链的本质是 `A.readObject → B.methodX → C.methodY → … → sink`，每一段的调用方只看方法名/签名，不关心被调用者的具体类型。寻找时按三种来源枚举：
  1. `Object` 类方法（`toString`、`hashCode`、`equals`）——所有类都有，重写实现千奇百怪；
  2. 接口方法——实现类多、调用点多，最典型的是 Commons Collections 的 `Transformer.transform(Object): Object`（原文统计 14 个实现类），签名宽泛（进出一个 Object），一个调用点就能承载任意实现；
  3. 通用方法——`get`、`set`、`entrySet`、`invoke` 等集合/反射 API 的高频方法。
- **如何逐段反查**：确定一个可控对象后可用的危险方法（如 `InvokerTransformer.transform` 能按字段反射调用任意方法），再用 IDE 的 Find Usages / Alt+F7 找「谁会调用这个方法名」。示例：`transform` 的调用者里找到 `TransformedMap.checkSetValue`，`checkSetValue` 只被父类 `AbstractInputCheckedMapDecorator.MapEntry.setValue` 调用，而 `setValue` 又被 `AnnotationInvocationHandler.readObject` 调用——入口就反推出来了。找不到合适实现时回到上一层换接口/换方法继续找。
- **把 sink 改写成可序列化的反射链**：`Runtime` 不可序列化，但 `Class` 可以。用 `InvokerTransformer("getMethod", ...)` 拿 `Runtime.getRuntime`、`InvokerTransformer("invoke", ...)` 调它、再 `InvokerTransformer("exec", ...)` 执行命令；`ChainedTransformer` 按数组顺序把上一个 `transform` 的返回值喂给下一个，构造时只放数据、反序列化时按序执行。
- **解决「参数不可控」**：`AnnotationInvocationHandler.readObject` 里 `setValue` 的参数由 JDK 传入、攻击者不可控；在链首放 `ConstantTransformer(Runtime.class)` 后，`transform` 无论收到什么参数都返回固定对象，从而让后续 `getMethod/invoke/exec` 的输入完全由攻击者决定。这类「用 Transform 组合吃掉不可控参数」是挖链时的常见修正手法。
- **版本修复点驱动变体**：JDK 8u71 把 `AnnotationInvocationHandler.readObject` 改为在局部 `LinkedHashMap` 上操作、不再对原 `memberValues` 调用 `setValue`/`entrySet`（CC1 失效）。但 `LazyMap.get` 这一段仍可用：换一个能在 `readObject` 中触发 `hashCode` 的类 `TiedMapEntry`（其 `hashCode` 调 `getValue` 再调 `map.get`），再用 `HashMap.readObject` 在计算 key 哈希时自动触发——得到 CC6。同理保留前半段、把 sink 换成 `TemplatesImpl.newTransformer`（`getTransletInstance → defineTransletClasses → TransletClassLoader.defineClass` 加载攻击者字节码）即 CC3，可绕开对 `Runtime` 的依赖、执行任意 Java 代码。
- **序列化时序坑**：链在**序列化侧**也会被触发（`HashMap.put`/`HashSet.add` 同样计算 `hashCode`），所以构造 payload 时要先用无害 `Transformer` 占位、序列化前反射改回真链；`LazyMap.get` 只在 key 不存在时调用 `transform`，本地触发后会把 key 写入 map，需要在 `put` 后 `remove` 掉。`TemplatesImpl` 直接调用时 `_tfactory` 为 transient 空值，需要反射补 `TransformerFactoryImpl`；被加载字节码的父类必须是 `AbstractTranslet`、且 `_name` 非空 `_class` 为空才会进入 `defineTransletClasses`。

## 触发条件

- 存在 Java 原生反序列化入口（`ObjectInputStream.readObject`、框架封装的 readObject 等），攻击者能提交字节流。
- classpath 含 Commons Collections <= 3.2.1（或其它带可用 functor/集合类的库）；JDK 版本决定哪条触发段可用：CC1 TransformedMap/LazyMap 代理需要 `AnnotationInvocationHandler.readObject` 未被修复（原文在 8u65 验证，8u71 修复后失效），CC6/CC3 在 8u71+ 仍可用。
- 链上每一段的被调用对象都由攻击者可控（字段可写、可构造），且中途没有白名单/类型校验截断。
- 目标没有部署反序列化过滤器（JEP 290 `ObjectInputFilter`、SerialKiller 等）拦截 gadget 类。

## 利用步骤

1. 列出所有可达的 `readObject`/反序列化入口，逐个反编译看其内部调用了哪些方法名。
2. 针对每个调用点，找同名方法在攻击者可控类中的危险实现：优先搜接口实现类（如 `Transformer`）、`toString/hashCode/equals` 重写、`get/set`。
3. 对候选桥接类用 Find Usages（Alt+F7）继续向上找调用者，直到能接到入口；每一段都确认调用的是接口/虚方法、对象由字段控制而非 `new` 死。
4. 把最终 sink 改写成可序列化的反射序列：`ChainedTransformer` + `ConstantTransformer` + `InvokerTransformer` 组合，或 `TemplatesImpl` 加载字节码；同步确认参数来源可被链首吸收。
5. 在本地写出最小 PoC：构造对象图 → 序列化 → 反序列化验证 sink 执行；若序列化阶段提前触发，按上面的时序坑用占位 Transformer、反射改字段、`remove` 键处理。
6. 对照目标 JDK/库版本检查每段是否被修复：失效的触发段（如 8u71 的 AnnotationInvocationHandler）保留可用前半段，按 CC6/CC3 思路换触发类或换 sink。
7. 目标环境无回显时，把 `Runtime.exec` 换成反连/写文件/JNDI 等 sink，或先用 DNSLog 确认。

## PoC

方法论无独立 PoC；原文用三条已验证的链演示同一思路（完整代码见原文与关联卡）。最小链条骨架：

```java
// CC1（TransformedMap 触发段，JDK <= 8u65）
Transformer[] ts = {
    new ConstantTransformer(Runtime.class),
    new InvokerTransformer("getMethod", new Class[]{String.class, Class[].class}, new Object[]{"getRuntime", null}),
    new InvokerTransformer("invoke", new Class[]{Object.class, Object[].class}, new Object[]{null, null}),
    new InvokerTransformer("exec", new Class[]{String.class}, new Object[]{"calc"})
};
Map m = TransformedMap.decorate(hashMapWithValueKey, null, new ChainedTransformer(ts));
// 外层 AnnotationInvocationHandler(Target.class, m).readObject -> setValue -> transform -> exec

// CC6（JDK 8u71+ 换触发段）
LazyMap lazy = LazyMap.decorate(hashMap, fakeTransformer);  // 先占位防序列化触发
TiedMapEntry entry = new TiedMapEntry(lazy, "k");
HashMap<Object,Object> out = new HashMap<>();
out.put(entry, "v");                                        // 此处会提前触发，需占位 + 事后反射恢复
setField(lazy, "factory", realChainedTransformer);
lazy.remove("k");                                           // 清除本地触发写入的键
// 反序列化 out -> HashMap.readObject -> hash(key) -> TiedMapEntry.hashCode -> LazyMap.get -> transform
```

## 变体与关联

- **CC1 TransformedMap 版**：[[web-java-deser-commonscollections-cc1-transformedmap]]；**CC1 LazyMap 动态代理版**：[[web-java-deser-commonscollections-cc1-lazymap-proxy]]。
- **CC6**：[[web-java-deser-commonscollections-cc6-hashmap-hashset-invokertransformer]]（含假 Transformer、反射改 `iTransformers`、`remove` 键的完整时序处理）。
- **CC3（TemplatesImpl 动态类加载）**：[[web-java-deser-commonscollections-cc3-invokertransformer-newtransformer-variant]]；`TemplatesImpl` 作为通用 sink 还出现在 [[web-java-deserialization-external-xalan-templatesimpl-sink]] 等大量链中。
- **自动化替代**：用 CodeQL 从 sink 反查 gadget 链见 [[code-analysis-vuln-discovery-codeql-java-gadget-chain-mining]]；图数据库 + AI 筛参见 [[code-analysis-source-audit-ai-sast-java-gadget-chain-mining]]；本卡是同类工作的人工推理版本。
- **其它桥接段**：`MapBackedSet` 等集合装饰类可作为替代触发点（原文提出但未给出完整可利用细节，使用前需自行验证是否在反序列化路径上真正调用 Map 方法）；`AbstractAction.putValue`、`BadAttributeValueExpException.toString` 等见 jdk 目录下对应卡。
- **边界**：链依赖具体库版本与 JDK 实现；Commons Collections 3.2.2+ 与 4.x 默认禁用了相关 functor 序列化；部署 JEP 290 过滤器/类白名单后整类思路失效。

## 检测与防御

- **入口收敛**：尽量避免 Java 原生反序列化处理不可信数据；必须使用时用 `ObjectInputFilter`（JEP 290）或 SerialKiller/NotSoSerial 对类做白名单，拒绝 `InvokerTransformer`、`TemplatesImpl`、`TiedMapEntry`、`AnnotationInvocationHandler` 等 gadget 类。
- **依赖治理**：升级/移除 Commons Collections 3.2.1 及以下版本；排查 classpath 中其它带反射调用能力的 functor/表达式库；SCA 对 gadget 依赖告警。
- **审计方法**：按本卡思路对自有代码做「readObject → 同名方法 → sink」反查，重点看反序列化入口是否把对象字段暴露给攻击者；静态扫描 `readObject` 中的虚调用/接口调用与 `Runtime.exec`、`newTransformer`、`JNDI lookup` 的距离。
- **运行检测**：反序列化流量中出现 `org.apache.commons.collections.functors`、`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl`、`TiedMapEntry` 等类名；`AnnotationInvocationHandler` 开头的序列化流；JVM 层对异常反序列化类加载告警。
- **兜底**：JVM 安全 manager 已废弃，不能作为主防线；最小权限运行、及时打 JDK 补丁（修复触发段只能提高门槛，CC6/CC3 类链不依赖旧 readObject 缺陷）。
