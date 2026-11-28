---
id: web-java-classloader-bcel-utility-encode-loadclass-primitive
title: BCEL ClassLoader $$BCEL$$ 编码加载任意字节码：Repository/Utility 编码与 loadClass 静态块执行
type: scenario
domain: web
path: web/java/classloader
technique: bcel-classloader-utility-encode-loadclass
aliases:
- BCEL ClassLoader
- $$BCEL$$ 加载字节码
- Utility.encode
- BCEL 动态加载
- com.sun.org.apache.bcel.internal.util.ClassLoader
tags:
- java
- classloader
- bcel
- bytecode
- rce
- jdk8
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V795
  verified_at: '2026-11-15T02:06:09+08:00'
  notes: 已对照原文与14张图核对：Repository.lookupClass+Utility.encode(true) 编码、BCELdecode loadClass($$BCEL$$...).newInstance() 弹计算器（img09/10）、TemplatesImpl/CC1/CC3/Shiro 各段与图片一致。版本修正：原文只写目标环境『jdk 8u65 + commons-collections4.0』，未写 8u251 受影响区间，按规则清除 affected_versions（正文保留 JDK 8u251 前内置 BCEL ClassLoader 的兼容性说明，与既有卡一致）。BCEL 原语无同链既有通用卡，dedup 判新增成立；Shiro 无数组链 merge 到 web-java-framework-shiro-classresolving-inputstream-no-array-cc-chain 成立。原文该卡无外部目标验证，仅本机 demo。
---

## 一句话结论

JDK 8u251 之前的 rt.jar 内置 `com.sun.org.apache.bcel.internal.util.ClassLoader`，它重写了 `loadClass`：类名以 `$$BCEL$$` 开头时，会把前缀后的字符串按 BCEL 格式解码成字节码并 `defineClass`。攻击者用 `Repository.lookupClass(Evil.class)` + `Utility.encode(bytes, true)` 生成 `$$BCEL$$...` 类名，再让目标执行 `new ClassLoader().loadClass(name)`（或 `Class.forName(name, true, loader)`），即可加载任意类；类加载/初始化只触发静态代码块，不执行构造器。

## 原理

- 字节码本质是 `byte[]`；正常加载需经过 `loadClass`/`findClass`/`defineClass`。`defineClass` 是 protected/final，业务代码很少直接调用，但某些类重写了它。
- BCEL 的 `com.sun.org.apache.bcel.internal.util.ClassLoader` 重写了 `loadClass(String)`：当类名以 `$$BCEL$$` 开头时，去掉前缀后用 `Utility.decode` 解码成 class 字节，再交给 BCEL 的 `ClassParser`/`defineClass` 加载。它不要求类名与真实类名一致。
- 编码端：`Repository.lookupClass(Evil.class)` 取得 `JavaClass`，`Utility.encode(javaClass.getBytes(), true)` 生成 BCEL 编码串；解码端 `loadClass("$$BCEL$$" + encoded)` 返回 Class。
- 执行时机：`loadClass` 只完成加载，静态代码块在类初始化时执行；`Class.forName(name, true, loader)`（initialize=true）会初始化类并触发 `<clinit>`，但不会实例化，所以恶意逻辑必须放在静态代码块；若用 `newInstance()` 则还会执行构造器。
- 依赖 JDK 内置 BCEL（8u251 之前）；高版本 JDK 移除该类后需目标自带 BCEL 依赖或改用其它加载器。

## 触发条件

- 目标 JDK 8u251 之前，内置 `com.sun.org.apache.bcel.internal.util.ClassLoader` 可用。
- 存在可控的类加载入口：应用/框架调用 `loadClass`/`Class.forName` 且类名可控（如 fastjson `@type`、表达式注入、反序列化链尾的 loader 调用等）。
- 攻击者能把恶意类编译为字节码并完成 BCEL 编码。
- 类加载时的初始化可触发静态代码块（`Class.forName(..., true, ...)` 或 loadClass 后初始化）。

## 利用步骤

1. 编写恶意类，把逻辑放在 `static {}` 块（BCEL 加载不实例化）。
2. 用 BCEL 编码：`Repository.lookupClass(Evil.class)` → `Utility.encode(cls.getBytes(), true)`，得到 `$l$...` 编码串。
3. 构造类名 `$$BCEL$$` + 编码串，交给目标的 BCEL ClassLoader（`new ClassLoader().loadClass(name)` 或 `Class.forName(name, true, loader)`）。
4. 静态代码块执行（如 `Runtime.exec`）；需要实例逻辑时在加载后调用 `newInstance()`。
5. 高版本 JDK 目标改为寻找自带 BCEL 的依赖或其它 defineClass 原语。

## PoC

```java
// 编码端
JavaClass cls = Repository.lookupClass(evil.BCELEvil.class);
String name = "$$BCEL$$" + Utility.encode(cls.getBytes(), true);

// 加载端（JDK 8u251 之前）
Class<?> c = new com.sun.org.apache.bcel.internal.util.ClassLoader().loadClass(name);
// 或 Class.forName(name, true, new com.sun.org.apache.bcel.internal.util.ClassLoader());
```

```java
// 恶意类：逻辑放静态块，BCEL 加载不触发构造器
public class BCELEvil {
    static {
        try { Runtime.getRuntime().exec("calc.exe"); } catch (Exception e) {}
    }
}
```

## 变体与关联

- 变体：`getOutputProperties`/`newTransformer` 等 TemplatesImpl 路径也能加载字节码；BCEL 是另一条无需反序列化字段的 loader。
- 关联：[[web-java-classloader-deserialization-memshell-loader-selection]]（TemplatesImpl/Groovy/BCEL 类加载原语选型与触发阶段差异）、[[web-java-rce-nashorn-bcel-jsp-webshell-av-bypass]]（BCEL 用于 JSP 免杀）、[[web-java-deser-fastjson-basicdatasource-bcel-no-egress]]（fastjson 不出网 BCEL 加载）。
- 边界：JDK 8u251+ 无内置 BCEL ClassLoader；目标类加载入口不可控、类初始化被延迟、或 RASP 拦截 `$$BCEL$$`/defineClass 时失效。

## 检测与防御

- 检测：类名/请求参数/序列化流中出现 `$$BCEL$$`、`com.sun.org.apache.bcel.internal`、`Utility.decode`、`ClassParser`；运行时监控异常 defineClass 与 `loadClass` 调用。
- 防御：升级 JDK（8u251+ 移除内置 BCEL）、移除不必要的 BCEL 依赖、对类加载入口做白名单、JEP 290/类名过滤、RASP 监控 defineClass。
