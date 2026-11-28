---
id: code-analysis-sast-jsp-webshell-jasper-taint-reflection-string-emulation
title: JSP Webshell 的 ASM 全程序污点查杀：Jasper 编译 + _jspService 参数判定 + 字符串常量模拟还原反射调用
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: jsp-webshell-asm-taint-jasper-string-emulation
aliases:
- JSP 马静态查杀
- Jasper 编译 JSP 污点分析
- _jspService 参数污点
- Base64 反射马检测
- 字节数组还原类名检测
tags:
- java
- jsp
- webshell
- asm
- taint-analysis
- static-analysis
- jasper
- tomcat
- passthrough
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V853
  verified_at: '2026-11-16T09:54:23+08:00'
  notes: 已对照原文与 29 张图逐项核对：JspC 编译参数（图3）、_jspService 签名与 1 号 request（图4/20）、文件名 _002d 转义（图7/8）、LDC/append/substring/Base64/BIPUSH/BASTORE/new String(byte[]) 模拟与反射类名判定（图21-29）均一致；已修正局限表述：使用方式称已支持冰蝎/哥斯拉/天蝎而末段称尚未支持，按原文保留两处版本差异；无组件版本标记
---

## 一句话结论

用 Jasper 把 web 目录中的 JSP 编译成 class（脚本片段全部进入 `_jspService`，`<%! %>` 声明的方法保持独立），对多方法调用图做逆拓扑序 passthrough 污点分析，以「`_jspService` 的 1 号参数 request 能否流入 Runtime.exec/ProcessBuilder」为判据，可覆盖只分析单方法时漏掉的多方法互相调用马；再在模拟操作数栈上跟踪 LDC 字符串、append/substring、Base64 解码与 BIPUSH/BASTORE 字节数组，把 `Class.forName(Base64 解码结果)` 或 `new String(byte[])` 还原出的 `java.lang.Runtime`/`java.lang.ProcessBuilder` 识别出来，即可查杀经过编码与反射的 JSP 马。

## 原理

- **JSP 到 class**：Jasper（Tomcat 的 JspC）把 JSP 编译为 Java 源码再编译成 class，脚本片段全部进入 `_jspService(HttpServletRequest request, HttpServletResponse response)`，JSP 里声明的方法编译后仍是独立方法。相比把 JSP 内容替换进固定模板再编译（只分析一个 invoke 方法）的做法，Jasper 不会因一个 JSP 内含多个方法而编译失败，且产物与真实运行时一致。
- **文件名映射坑**：Jasper 会把文件名中的非 Java 标识符字符转义（如 `-` 变成 `_002d`），编译产物名与原 JSP 名不能直接对应；扫描器要实现转义还原或映射表，才能把告警落回原始文件。
- **为什么是 request 的 1 号参数**：静态方法 0 号是第一个显式参数；`_jspService` 是非静态方法，0 号是 this，1 号才是 request。若分析结论为「调用者的 1 号入参可流入 sink 的某一号入参」，对 `_jspService` 就意味着 request 的可控数据能进入危险方法，据此判为 webshell。
- **多方法调用图与逆拓扑序**：JSP 马可定义 helper 方法并在 `_jspService` 中调用，污点需跨方法传播。先收集「方法 → 被调用方法」的边，再 DFS 逆拓扑排序（a→b→c 时先分析 c 再 b 再 a），保证分析调用者时被调用者的 passthrough 已知；passthrough 记录「第几号入参能污染返回值」。
- **sink 反向传播**：从逆拓扑序最前的方法开始，遇到 Runtime.exec/ProcessBuilder 等危险方法就把「方法 + 能流入 sink 的入参号」记入危险集合；继续分析后续方法时，若某方法能流入危险集合中已记录方法的对应入参，就把自己加入集合；如此传播到 `_jspService`，若其 1 号参数在集合中即命中。污点引擎本身需构造器/集合/返回值的修补（见关联卡），否则 helper 内部的 `new String(...)`、`ProcessBuilder(List)` 会把链断掉。
- **字符串常量模拟**：普通「参数下标」污点在 `Class.forName(new String(decoder.decodeBuffer("amF2YS5sYW5nLlByb2Nlc3NCdWlsZGVy")))` 这类代码上会断，因为类名来自常量而非 request 参数。做法是在模拟执行时把 LDC 压入的字符串存进操作数栈污点槽；遇到 append/substring 按真实语义拼出新串或截取；遇到 Base64 的 decodeBuffer 实际解码并把结果串替换进栈；遇到 BIPUSH 把 ascii 码压栈、BASTORE 收集进 ArrayList，调用 `new String(byte[])` 时还原成字符串。当栈上字符串命中 `java.lang.Runtime` 或 `java.lang.ProcessBuilder` 且该对象被反射调用（getMethod/getDeclaredMethod/invoke/newInstance），即可判定——正常业务会直接调用，用反射叠加常量编码隐藏类名基本是攻击者行为。
- **白名单**：String.valueOf、Base64 的 decodeBuffer/decodeBufferToByteBuffer/decode、Class.getDeclaredMethod/getDeclaredConstructors/getConstructor/getMethod、List.add、Constructor.newInstance、Method.invoke、Process.getInputStream、Scanner 构造与 next/nextLine、String.getBytes 等签名需显式声明传播规则，否则模拟器不会传递；白名单写在基础 visitor 中共用，可同时修正 JDK passthrough 的漏判。
- **局限**：正文末段自述「目前只能检测 Runtime、ProcessBuilder 的一句话木马，冰蝎等多功能木马的马上就会加上」，而「使用方式」一节称已支持 Runtime/ProcessBuilder/ScriptEngine/冰蝎/哥斯拉/天蝎检测（两处应为工具不同版本的描述，以工具当前版本为准），文中内置的分析示例只覆盖命令执行 sink 与落地型 JSP，加密多功能马需要额外的解密与 sink 建模；内存马、动态加载类与完全运行时拼接的字符串不在文件扫描范围内。

## 触发条件

- 目标为 Tomcat/Jasper 类容器的 web 目录（JSP 应用），且能提供完整的中间件 lib 与依赖 jar，否则 Jasper 编译会失败（因此要指定 web 目录而非单个 JSP）。
- 使用或复刻 ASM 污点分析工具（JspFinder/JSPKiller 一类），并已处理多方法调用图的逆拓扑分析，或接受单方法分析的限制。
- 待查杀的 JSP 马最终触达 Runtime.exec/ProcessBuilder（直接、经方法调用或经常量编码后反射）；纯加密载荷马不适用。
- 静态查杀只对文件落地型 JSP 有效；内存马、动态注册的 servlet/filter 不在扫描范围。

## 利用步骤

1. 选定 web 根目录与中间件 lib 目录，把依赖 jar 拼成 classpath 交给 JspC（setCompile、setUriroot、setOutputDir、setClassPath），逐 JSP 编译。
2. 保存编译后 class，实现 `_002d` 一类转义文件名到原 JSP 的映射。
3. 对 class 用 ASM 收集方法调用边，做 DFS 逆拓扑排序。
4. 按逆拓扑序做 passthrough 分析，得到每个方法「哪些入参污染返回值」；JDK 部分加载预计算结果，目标方法实时分析，白名单补传播规则。
5. 从 sink 反向传播：Runtime.exec/ProcessBuilder 先入危险集合，逐步把「能流入危险入参」的上游方法加入，直到 `_jspService`；1 号参数可控即报 webshell。
6. 对含拼接/Base64/字节数组还原/反射的代码开启字符串常量模拟，栈上还原出 Runtime/ProcessBuilder 类名且被反射调用时同样告警。
7. 人工复核命中文件：确认 sink 是否真正执行、类名与调用链是否可达，排除业务正常使用反射的误报。

## PoC

无 PoC（检测方法论/工具卡）。最小判定伪代码：

```java
// _jspService 非静态：0=this, 1=request
if (methodName.equals("_jspService") && evilDataflow.containsParam(1)) {
    report(originalJspFile);      // request 可控数据流入 Runtime/ProcessBuilder
}
// 常量模拟：栈上还原出的类名命中反射调用
if (stackStrings.contains("java.lang.Runtime")
        || stackStrings.contains("java.lang.ProcessBuilder")) {
    reportSuspiciousReflection(originalJspFile);
}
```

## 变体与关联

- 单方法版：把 JSP 内容塞进模板的 invoke 方法后只分析一个方法，遇到多方法马漏报；本卡的逆拓扑多方法分析是其升级。
- ASM 污点模拟的构造器/集合/返回值修补见 [[code-analysis-sast-asm-stack-taint-simulation-constructor-collection-return-fixes]]。
- gadgetinspector 式挖链与 ACAF 的 sink 特征匹配分别见 [[code-analysis-vuln-discovery-gadgetinspector-taint-analysis-improvements]] 与 [[code-analysis-sast-acaf-sink-demo-passthrough-feature-audit]]。
- 变体：常量模拟可扩展到 hex、gzip、字符异或等编码；反射检测可扩展到 ScriptEngine/ClassLoader 等 sink；对加密马需额外的密钥与解密逻辑或流量侧检测。

## 检测与防御

- 本卡本身是检测侧技术：对 web 目录中落地的 JSP 做静态扫描，结合「request 参数流入命令执行」与「反射 + 编码类名」两类特征，可在不运行应用的情况下发现 webshell。
- 盲区：内存马、编译期生成/动态加载的类、加密载荷与完全运行时拼接的字符串会绕过；扫描器应与文件完整性监控、流量检测、RASP 联合使用。
- 对该类查杀手段的规避面：只在 `_jspService` 直接调用命令执行、或只做一层 Base64 混淆，都可能被命中；把逻辑拆成多个方法不会规避逆拓扑分析。
