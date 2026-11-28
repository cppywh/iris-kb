---
id: code-analysis-vuln-discovery-gadgetinspector-taint-analysis-improvements
title: GadgetInspector 自动化挖链的 ASM 污点分析与改造要点：继承方法、路径爆炸、transient、动态代理与 Source/Sink 增强
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: gadgetinspector-asm-taint-gadget-chain-mining-improvements
aliases:
- GadgetInspector 改造
- Gadgetor
- 反序列化利用链自动挖掘
- ASM MethodVisitor 污点分析
- gadget 静态挖掘优化
- InvocationHandler source chain sink
tags:
- java
- deserialization
- gadget
- vuln-discovery
- static-analysis
- asm
- taint-analysis
- agent
- invocationhandler
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:35:45+08:00'
  notes: 已对照原文与图01-07核对：Gadgetor 主流程 collectBasicData→DFS 逆拓扑排序→方法内/方法间污点分析→discoverGadgetChain、继承/类方法/方法实现映射收集、Sink 分类（FileIO/CmdExec/ScriptEngine/Shutdown/ClassLoader/Reflection/JDBC URL/Compiler/XXE/RMI/JNDI/LoadLibrary/SQL）、包内特定 Sink（PyCode/CC Transformer/BeanComparator/GroovyShell/MethodClosure/Hibernate Getter/MemberBox/JavaMembers/ROME ToStringBean）与扫描日志（891452 条污点传播、2220 个 Source、6 条链）均一致；继承方法、路径爆炸、transient、动态代理、Agent、Source/Sink 前后置、反射误报等改造点与原文逐条对应。dedup 除自身外均 related/new，属不同工具/方法论。无 PoC（方法论卡），severity low 合理。原文未涉及产品版本，未设置 affected_versions。
---

## 一句话结论

GadgetInspector 用 ASM 读取 Java 字节码、模拟 JVM 帧栈做方法内/方法间污点传播，从 `readObject` 等 Source 出发经方法调用链到达 `Runtime.exec` 等 Sink，自动枚举反序列化利用链；在真实多依赖环境提高召回与准确率，需要对继承方法查找、路径爆炸去重、transient 字段、动态代理 `InvocationHandler` 的多重角色、Agent 获取运行时类、Source/Sink 增补与前后置、反射 Sink 的可控性误报做针对性改造（原作者的 Gadgetor 即按此思路重构）。

## 原理

- **信息收集与调用图**：工具用 ASM `ClassReader` 读取全部类，自定义 `MethodVisitor` 记录全限定类名、方法名、描述符；解析继承关系与方法继承，得到类/方法映射，再以 DFS 逆拓扑排序（递归后序遍历）把方法调用图线性化，处理环式调用与重复排序。
- **污点分析（核心）**：用自定义 `MethodVisitor` 模拟局部变量表与操作数栈的变化（参考 ASM `AnalyzerAdapter` 思路），在栈顶数据打“入参索引”标记，在字段访问、方法调用时按规则传播或清除标记：
  - 方法内：判断哪些入参能影响方法返回值；
  - 方法间：判断调用者入参能否污染被调用者的参数。
  由此得到“方法 A 能污染方法 B 的哪些参数”的关系，用于串联利用链。
- **Source 与 Sink**：Source 包括重写 `finalize`、重写 `readObject`、`InvocationHandler` 子类的 `invoke`、重写 `equals`/`hashCode`、指定包下 `Closure` 的 `call`/`doCall`；Sink 包括 `FileInputStream`/`FileOutputStream` 的创建与写出、`Runtime` 执行命令、反射调用、`URLClassLoader` 实例化、`URL` 建立连接以及特定包下利用点（如 PyCode）。链构造从 Source 方法出发，找它能污染的方法，并在该方法及其子类方法中继续寻找，直到命中 Sink。
- **改造要点（原文价值所在）**：
  1. **继承方法漏报**：工具为方法签名加入了所在类信息，子类继承父类的方法查找时结果为空，导致链构造漏报；需在构造链时把继承自父类的方法还原到子类视角。
  2. **路径爆炸**：长链中大量重复方法调用，需对调用链去重并对同一方法出现次数设阈值。
  3. **transient 字段**：工具默认忽略 transient 字段，但自定义 `writeObject`/`readObject` 可手工还原其状态（如 ysoserial MozillaRhino1 链中的 `MemberBox`），transient 字段对象不会被自动反序列化但可参与反序列化流程；静态分析需按维度判断而不能一刀切忽略。
  4. **动态代理**：`InvocationHandler` 可同时充当 Source（CC1 的 `AnnotationInvocationHandler#invoke` 触发 `TransformedMap#get`）、Chain（CC3 中作为 LazyMap 的代理 handler 串链）与 Sink（Jdk7u21 的 `equalsImpl` 触发代理对象全部方法），必须特殊处理，否则经典 CC 链扫不全。
  5. **Java Agent**：静态分析拿不到运行时动态加载/生成的类，可用 Java Agent 获取运行系统中全部已加载类再分析（工具自身依赖需排除）。
  6. **Source/Sink 增补与前后置**：补充缺失的 Source/Sink；并将已知触发点前置/后置以缩短链——例如把 `org.apache.commons.collections.Transformer#transform` 直接作为 Sink（无需走到 `Method#invoke`），把 `InvocationHandler#invoke` 直接作为入口。
  7. **反射误报**：`Method.invoke` 作为 Sink 需要 Method 对象与调用参数都可控；但 `Class#getMethod` 在污点分析中只要有一个参数能影响结果就会传播，容易产生误报，需对反射 Sink 特殊处理或人工复核。
- **效果与局限**：作者重构的 Gadgetor 保留帧栈污点分析核心、优化流程并丰富 Sink，对开源项目测试得到 6 条利用链，但仍有误报需要人工审查；自动化结果的最终可信度依赖人工按依赖版本与真实反序列化入口验证。

## 触发条件

- 针对 Java 应用/依赖 jar 做反序列化 gadget 挖掘，已收集到目标 classpath（源码或字节码）。
- 具备运行 GadgetInspector/Gadgetor 等基于 ASM 的静态分析工具的环境（JDK、依赖 jar）。
- 目标组件使用 Java 原生序列化或语言内建反序列化（原生 readObject 体系）。
- 接受静态分析存在误报，需要人工复核链的依赖版本与入口可达性。

## 利用步骤

1. 收集目标应用的全部依赖 jar（含间接依赖），作为工具的 classpath 输入。
2. 运行 GadgetInspector/Gadgetor，得到 Source→Sink 的候选利用链列表。
3. 按上述改造点过滤：继承方法链是否真实存在、链长度与重复方法是否异常、transient 字段是否有自定义读写方法、动态代理 handler 是否参与、反射调用参数是否真实可控。
4. 对候选链回到源码确认依赖版本中的类与方法签名、字段可见性与可序列化性，剔除因依赖更新失效的链。
5. 在本地按链构造序列化对象并反序列化验证（命令执行/文件写入等 Sink），确认无副作用后再用于目标评估。
6. 对无法扫出的链（运行时生成类、强反射/代理混淆）可用 Java Agent 收集运行时类或手工补链。

## PoC

无 PoC：原文为工具方法论与改造记录，仅给出 Gadgetor 项目结构截图与一次开源项目扫描得到 6 条利用链的结果截图，未提供具体链、对象图或 payload；复现需自备 GadgetInspector/Gadgetor 与目标依赖 jar。

## 变体与关联

- Tabby 论文的可控性剪枝 + Gadget 链回溯算法见 [[code-analysis-vuln-discovery-tabby-cpg-controllability-gadget-chain-algorithm]]；CodeQL 规则挖链见 [[code-analysis-vuln-discovery-codeql-java-gadget-chain-mining]]。
- 反序列化 Source 点的 JDK 调用路径（readObject/readResolve/readExternal）见 [[code-analysis-vuln-discovery-java-deser-three-source-points]]。
- 手工 POP/反序列化链审计见 [[code-analysis-vuln-discovery-php-pop-chain-manual-tracing]]（PHP 侧对照）。
- 自动挖掘与传统 ysoserial/marshalsec 的互补关系：工具负责在陌生依赖中发现候选链，人工负责验证与构造 payload。

## 检测与防御

- **防御方视角**：理解工具盲区（动态代理、transient、运行时类、反射）有助于设计更全面的反序列化过滤；启用 `ObjectInputFilter`/序列化黑名单，限制 `InvocationHandler`、`TemplatesImpl`、`PriorityQueue` 等高风险类型。
- **依赖治理**：升级存在公开 gadget 的组件版本、移除无用依赖，降低可利用链数量；对无法升级的组件做类白名单。
- **检测**：结合静态扫描结果对高风险 gadget 类做运行时告警；监控反序列化入口的异常类加载与命令执行行为。
