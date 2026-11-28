---
id: web-java-classloader-forname-initialize-static-block-exec
title: 可控 Class.forName 类名触发类初始化：static 初始化块执行任意代码（含 $ 内部类与 fastjson checkAutoType 关联）
type: scenario
domain: web
path: web/java/classloader
technique: forname-initialize-static-block-exec
aliases:
- Class.forName 利用
- 静态初始化块 RCE
- forName initialize=true
- 类初始化触发代码执行
- 内部类 $ 加载
tags:
- java
- classloader
- reflection
- class-initialization
- static-initializer
- rce
- fastjson
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V750
  verified_at: '2026-11-14T11:48:01+08:00'
  notes: 已对照原文与全部 8 张截图核对：forName 单参重载 initialize=true、TrainPrint 仅 static 块/实例化顺序（img02/03）、TouchFile static 块 exec 示例、$ 内部类加载与 fastjson checkAutoType typeName.replace('$','.') 源码行（img04）均一致；卡内 fastjson 关联表述限于原文范围。未验证点：未复跑 TouchFile/反射示例，利用依赖恶意类进入目标类路径的投放前提（卡内已注明，confidence medium）。
---

## 一句话结论

`Class.forName(String)` 等价于 `Class.forName(name, true, currentLoader)`，`initialize=true` 会在返回 Class 对象前完成类初始化并执行 `static {}` 静态初始化块；当应用的反射加载点把可控字符串传入 `Class.forName`（插件/配置驱动加载、反序列化 gadget、表达式执行等），攻击者只要能让恶意类进入目标可加载的类路径，即可在该调用点执行任意代码，无需实例化对象或调用任何方法。

## 原理

- **类加载与初始化的语义**：JVM 中类经历加载、链接（验证/准备/解析）、初始化。初始化阶段执行静态初始化块与静态字段赋值，且 JVM 保证每个类只初始化一次。`Class.forName(name, true, loader)` 的第二个参数即「是否初始化」；单参重载默认 `initialize=true`，因此「加载类」这一步本身就带有执行副作用。
- **三种初始化时机对比**：`Class.forName(name)` 只触发 static 初始化块；`new` 实例化依次触发 static 块 → 非静态初始化块 → 构造器；而使用 `Class.forName(name, false, loader)` 只加载不初始化，不执行 static 块——这也解释了为什么同一个类在两种调用下行为不同。
- **攻击面**：任何把外部可控字符串交给 `Class.forName` 的代码都是潜在 sink，例如反射式插件/驱动加载、配置项指定的类名、反序列化过程中的类名解析。攻击者构造带恶意 `static {}` 的类（例如块内 `Runtime.getRuntime().exec(...)`），让其出现在目标类路径（上传 JAR/class 到 `WEB-INF/lib` 或可加载目录、依赖/供应链投毒、URLClassLoader 远程类加载、或利用目标既有类的危险静态块），随后触发 `forName` 即可执行代码。
- **内部类命名**：内部类编译为 `Outer$Inner.class`，`Class.forName("Outer$Inner")` 可直接加载；这也是 fastjson `checkAutoType` 在解析类名时执行 `typeName.replace('$', '.')` 的原因——攻击者可用 `$` 形式绕过某些基于明文类名的黑名单/白名单匹配，加载到内部类。
- 为什么值得单独关注：常规命令执行挖掘关注「调用某个方法」，而类初始化的副作用发生在方法调用之前，静态代码审计容易漏掉；对攻击者而言，这提供了只靠「加载」动作即可执行的 payload 入口。

## 触发条件

- 目标代码存在可控类名进入 `Class.forName`（或等价 `ClassLoader.loadClass` 后显式初始化的路径）。
- 恶意类可被目标类加载器加载：能向 classpath/`WEB-INF/lib`/共享库目录写入、能投毒依赖、能通过远程类加载机制提供类，或目标自身存在可被滥用的危险静态块类。
- JVM 未禁止该反射加载（模块化 JDK 对部分类有限制，但不影响加载业务类路径上的类）。

## 利用步骤

1. 审计/探测可控的 `Class.forName` 调用点（参数来源、是否 initialize、类加载器来源）。
2. 编写恶意类，把代码放入 `static {}` 初始化块（如执行命令、写文件、发起反连）。
3. 将恶意类投放到目标可加载的位置（上传 JAR 到 `WEB-INF/lib`、依赖投毒、远程 codebase 等），并确保内部类/包名与调用点拼接规则一致（注意 `$` 与 `.` 的差异）。
4. 触发携带可控类名的 `Class.forName` 调用；类初始化时执行静态块，完成代码执行。
5. 若调用点只加载不初始化（`initialize=false`），可结合后续 `newInstance`/方法调用或反射显式触发初始化。

## PoC

恶意类（静态块在类初始化时执行命令）：

```java
public class TouchFile {
    static {
        try {
            Runtime.getRuntime().exec(new String[]{"touch", "/tmp/success"});
        } catch (Exception e) { }
    }
}
```

假设目标存在可控类名的反射加载点：

```java
public void ref(String name) throws Exception {
    Class.forName(name);   // initialize=true -> 执行 TouchFile 的 static 块
}
```

调用 `ref("TouchFile")`（或 `ref("Outer$Inner")` 加载内部类形式的恶意类）即触发命令执行。原文同时用 TrainPrint 示例验证了初始化顺序：`Class.forName` 仅执行 static 块，`new` 才执行非静态初始化块与构造器。

说明：原文为 Java 反射基础学习笔记，该原语以代码示例给出，未在真实目标上端到端复现；利用成立依赖「恶意类可进入目标类路径」这一投放前提。

## 变体与关联

- fastjson `checkAutoType` 会把类名中的 `$` 替换为 `.` 再尝试加载，`$` 内部类写法可影响基于类名字符串的黑白名单判断（见原文源码截图）。
- JDBC Driver SPI 劫持：恶意驱动 JAR 被 `ServiceLoader` 加载时同样靠静态初始化块完成注册与自启动，见 `[[web-java-classloader-jdbc-driver-spi-credential-theft]]`。
- 类加载后的方法调用路线（反射执行 Runtime.exec/ProcessBuilder、私有构造器/方法）见 `[[web-java-rce-processimpl-constructor-reflect-exec]]` 及沙箱逃逸相关卡；本卡聚焦「加载即执行」的初始化副作用。
- 若可控的是 `ClassLoader.loadClass` 而非 `Class.forName`，默认只加载不初始化，需要额外触发初始化（如 `Class.forName(name, true, loader)`、`newInstance`）。

## 检测与防御

- 代码审计：枚举所有 `Class.forName`/`loadClass` 调用点，确认类名参数来源是否可控、是否白名单校验；对配置驱动的类名加载做严格白名单。
- 类路径完整性：禁止或监控向 `WEB-INF/lib`、应用 classpath 目录、共享库目录写入的行为（文件完整性监控），依赖锁定与 JAR 签名校验，防止依赖投毒。
- 运行时检测：开启 `-verbose:class`/JFR 类加载事件或 RASP，监控异常类名（非常规包名、`$` 内部类、临时目录来源 JAR）的加载与随后的进程创建；结合静态块中常见的 `Runtime.exec`/网络外连行为关联告警。
- 防御：最小化反射式加载面，配置项类名白名单化；对上传文件校验类型与落点；保持 JDK 与组件补丁，降低配合反序列化 gadget 的可利用性。
