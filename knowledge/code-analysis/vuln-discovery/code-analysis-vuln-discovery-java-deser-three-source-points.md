---
id: code-analysis-vuln-discovery-java-deser-three-source-points
title: 反序列化 gadget 挖掘的三个 source 点：readObject/readResolve/readExternal 的调用路径与筛选规则
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: java-deser-source-points-readobject-readresolve-readexternal
aliases:
- 反序列化 source 点
- readObject readResolve readExternal
- GadgetInspector source 收集
- gadget 挖掘入口
- ObjectInputStream 入口方法
tags:
- java
- deserialization
- gadget
- vuln-discovery
- readobject
- readresolve
- readexternal
- objectinputstream
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V795
  verified_at: '2026-11-15T02:09:59+08:00'
  notes: 已对照原文与全部19图核对：TC_OBJECT=115/TC_CLASSDESC=114、readClassDesc→readNonProxyDesc→resolveClass(Class.forName)→initNonProxy、readSerialData 中 hasReadObjectMethod+invokeReadObject、hasReadResolveMethod+invokeReadResolve、isExternalizable→readExternalData→obj.readExternal 的源码行号与调用栈截图均一致；三 source 筛选规则与原文总结一致。与既有手工挖链/Tabby/CodeQL/private-readObject 卡为 related 互补，无同题卡，新增成立。原文无版本区间、无 CVE。
---

## 一句话结论

自动化挖掘 Java 反序列化 gadget 时，source 点不止 `readObject`：非 Externalizable 类走 `readSerialData`，由 `ObjectStreamClass.hasReadObjectMethod()` 判断后反射调用 private `readObject`；随后 `readOrdinaryObject` 用 `hasReadResolveMethod()` 判断并反射调用 `readResolve`（返回值替换对象）；实现 `Externalizable` 的类走 `readExternalData`，直接虚调用 `readExternal`。因此工具可模糊筛选「实现 Serializable/Externalizable 且存在这三个方法之一」的类作为 source 候选。

## 原理

- 入口：`ObjectInputStream.readObject()` → `readObject0()`；`readObject0` 从流中读 `tc` 字节（`TC_OBJECT=115`）进入 `readOrdinaryObject`；后者用 `readClassDesc()` 读类描述符（`TC_CLASSDESC=114`）→ `readNonProxyDesc` → `resolveClass`（JDK 默认实现内部 `Class.forName` 加载类）→ `initNonProxy` 把 Class 写入 `ObjectStreamClass`，再回到 `readOrdinaryObject` 实例化对象。
- `readObject` 路径：实例化后调用 `isExternalizable` 判断；非 Externalizable 进入 `readSerialData`，遍历类层次中每个描述符，`hasReadObjectMethod()` 为真时调用 `slotDesc.invokeReadObject(obj, this)`（反射调用 private `readObject(ObjectInputStream)`），否则 `defaultReadFields` 读取默认字段。调用栈：`ObjectInputStream.readObject → readObject0 → readOrdinaryObject → readSerialData → ObjectStreamClass.invokeReadObject → Method.invoke → 业务 readObject`。
- `readResolve` 路径：`readSerialData` 之后，`readOrdinaryObject` 用 `hasReadResolveMethod()` 判断，存在则 `invokeReadResolve` 反射调用 `readResolve()`；其返回值作为流中对象的替代结果返回给调用者。很多单例/枚举与 gadget（如 MarshalledObject 类二次反序列化）都利用这一跳。
- `readExternal` 路径：类实现 `Externalizable` 时 `isExternalizable` 为真，进入 `readExternalData`，对非空对象直接调用 `obj.readExternal(in)`（接口虚调用，不是反射）。注意 Externalizable 类需要 public 无参构造器，反序列化时会先执行该构造器再调用 readExternal。
- 筛选规则：source 候选 = class 实现 `Serializable`（或 `Externalizable`，其继承 Serializable）且声明了任一方法：private `readObject(ObjectInputStream)`、private/protected（任意可见性均可被 `getDeclaredMethod` 找到并由 `hasReadResolveMethod` 判定）的 `readResolve()`、public `readExternal(ObjectInput)`。GadgetInspector 改造中可直接按方法名/签名模糊匹配收集 source。
- 边界：`readObject` 与 `readResolve` 只在非 Externalizable（或 readResolve 独立存在）路径处理；`readObjectNoData`、`readResolve` 的可见性细节与 `writeReplace` 是额外 source/write 钩子，需单独纳入规则。

## 触发条件

- 使用 Java 原生序列化/反序列化的代码或框架，存在可控字节流入口。
- 目标 classpath 上存在实现 Serializable/Externalizable 且带上述方法的类（业务类或第三方库）。
- 进行 gadget 链挖掘、GadgetInspector/静态分析规则改造，或审计反序列化入口。
- 需要区分 JDK 版本差异（Externalizable 构造函数是否执行、readResolve 是否被调用等）。

## 利用步骤

1. 建立测试类：Test1 实现 Serializable 并写 private readObject + readResolve；Test2 实现 Externalizable 并写 readExternal。
2. 序列化/反序列化 Test1，观察 readObject 先被调用、readResolve 随后被调用（断点或打印）。
3. 序列化/反序列化 Test2，观察走 readExternalData 并在 readExternal 中断下。
4. 在静态分析工具中按筛选规则枚举 classpath 中所有 Serializable/Externalizable 且含三方法的类，作为 source 节点。
5. 对每个 source 节点继续做「方法内虚调用 → 同名方法 → sink」的数据流分析（见关联卡）。
6. 本地构造最小对象图验证 source 是否真的在反序列化路径上被触发（注意 Externalizable 构造器、readResolve 返回值替换等差异）。

## PoC

```java
class Test1 implements Serializable {
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        System.out.println("readObject");
    }
    private Object readResolve() {
        System.out.println("readResolve");
        return new Test1();
    }
}
class Test2 implements Externalizable {
    public void writeExternal(ObjectOutput out) throws IOException {}
    public void readExternal(ObjectInput in) throws IOException, ClassNotFoundException {
        System.out.println("readExternal");
    }
}
// 分别 writeObject/readObject Test1、Test2，打印顺序验证调用路径
```

原文实测调用栈（Test1.readObject）：

```text
readObject, Test1
Method.invoke
ObjectStreamClass.invokeReadObject:1170
ObjectInputStream.readSerialData:2178
ObjectInputStream.readOrdinaryObject:2069
ObjectInputStream.readObject0:1573
ObjectInputStream.readObject:431
```

## 变体与关联

- 关联：[[web-java-deser-objectstreamclass-private-readobject-hook]]（readObject 必须为 private 的签名与 ObjectStreamClass 查找机制）。
- 关联：[[web-java-deser-gadget-chain-manual-same-method-mining]]（手工从 readObject 入口按同名方法反查 gadget 链的方法论）、[[code-analysis-vuln-discovery-tabby-cpg-gadget-chain-mining]]（Tabby 自动化挖链）、[[code-analysis-vuln-discovery-codeql-java-gadget-chain-mining]]（CodeQL 从 sink 反查）。
- 变体：`readObjectNoData` 在流中缺少类数据时调用；`writeReplace`/`writeObject` 在序列化侧；`readResolve` 返回值替换对象这一特性常被用于二次反序列化包装类（如 WebLogic MarshalledObject）。
- 边界：JDK 版本与类加载器影响 resolveClass；Externalizable 构造函数执行、JEP 290 过滤器、类白名单会改变可达性。

## 检测与防御

- 防御：对不可信流使用 JEP 290 `ObjectInputFilter` 白名单，拒绝非业务类；审计并收敛实现 Serializable 且带 readObject/readResolve/readExternal 的类，检查其中的危险操作（反射、JNDI、文件写、方法句柄）。
- 检测：反序列化流量出现 `readResolve`/`readExternal` 包装类（如 `MarshalledObject`、`StreamMessageImpl`）时，按二次反序列化链告警；静态扫描 source 方法中的危险 sink。
- 工具：将三 source 点纳入 GadgetInspector/CodeQL 规则时，同时记录方法可见性与签名，避免漏报（readObject/readResolve 可能为 private）。
