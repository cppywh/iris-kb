---
id: code-analysis-sast-asm-stack-taint-simulation-constructor-collection-return-fixes
title: ASM 栈帧污点模拟的三处修补：new 构造器污染栈顶、集合 add 回写局部变量与 RETURN 只导出参数下标
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: asm-stack-simulation-taint-constructor-collection-return
aliases:
- 构造器污点传播
- new String 污点断链
- list.add 污点局部变量回写
- instruction 标记
- passthrough 预计算
tags:
- java
- asm
- taint-analysis
- bytecode
- jvm
- static-analysis
- passthrough
- gadget-inspector
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V853
  verified_at: '2026-11-16T09:54:20+08:00'
  notes: 已对照原文与 29 张图逐项核对：new String 构造器断链（new/dup/aload_1/invokespecial/areturn）与 retSize==0 并入栈顶修补（图11/14）、ASTORE instruction 标记与 List.add 回写（图18/24）、RETURN 只导出 Integer 参数下标（图19）、30 万级 JDK passthrough 预计算与白名单（图9）均一致；无组件版本标记（Tomcat 8.0.50 仅为测试环境）
---

## 一句话结论

gadgetinspector 式 ASM 栈帧模拟只把「有返回值的方法调用的返回值」当作污点载体，遇到 `return new String(arg)`（构造器返回 void 但 new 出的对象已带污点）、`list.add(cmd)`（List 引用与参数都出栈后污点无处附着）和返回指令导出「第几号入参污染返回值」的语义时都会断链；分别用「retSize==0 时把结果污点并入调用后的栈顶」「ASTORE 时给局部变量打 instruction 标记、List.add 按标记回写局部变量」「RETURN 只导出 Integer 参数下标」三处修补，才能让污点穿过这些字节码形态。

## 原理

- **模拟基础**：ASM MethodVisitor 在 visitInsn/visitMethodInsn 中维护模拟的操作数栈与局部变量表，每个槽保存一个集合，元素是「入参下标」（Integer，非静态方法 0 号是 this、1 号才是第一个显式参数）或自定义标记。passthrough 分析回答「第几号入参能污染返回值」，跨方法时按调用图的逆拓扑序计算：先算被调用者的入参到返回值关系，再算调用者；调用图有环或重复调用时用去重/阈值控制路径爆炸。
- **构造器 new 的断链与修补**：`return new String(evil)` 的字节码为 `new String; dup; aload_1; invokespecial <init>; areturn`。模拟 invokespecial 时按 JVM 语义弹出对象引用与参数，构造方法描述符返回 void（retSize==0），框架便认为「无返回值、栈上无污点」，areturn 取到的是空槽。但真实 JVM 此时留在栈顶的是初始化完成的 String 对象，它承载了参数污点。修补：super.visitMethodInsn 之后，若 retSize==0、操作数栈非空且本次调用的结果污点集合非空，就把结果污点并入调用后的栈顶槽；之后对该对象的任何使用都继续传播。
- **集合 add 的断链与修补**：`List list=new ArrayList(); list.add(cmd); new ProcessBuilder(list)` 中 invokeinterface List.add 会把 list 引用与 cmd 都弹出，方法返回 boolean 但不带污点，污点既不在栈上也不在返回值里。修补分两步：模拟 ASTORE 时把「instruction<局部变量号>」标记加入该局部变量槽，记录「这个对象来自哪个局部变量」；处理 `List.add(Object)` 时从接收者 list 的污点集里找 instruction 标记解析局部变量号，把 add 实参的污点回写到该局部变量槽。后续 aload 取出 list 时污点仍在，即可流入 ProcessBuilder 构造器。
- **RETURN 导出语义**：一个方法分析完毕后，返回给调用图的结果只能包含「第几号入参」，不能把 instruction 等内部标记混入，否则跨方法结果不可比较。修补：IRETURN/FRETURN/ARETURN 取操作数栈顶、LRETURN/DRETURN 取第二个槽，只把 Integer 元素加入 returnTaint；RETURN（void）不导出。
- **性能与召回**：JDK 方法数量可达 30 万级，每次扫描都实时做 passthrough 很慢；可先把 JDK 的 passthrough 结果预计算落盘（如 passthrough.dat），扫描目标时只实时分析目标方法。gadgetinspector 对 JDK 的判定有漏（如 0、1 号参数都可污染时只报 0 号），常用「类名/方法名/描述符/参数位置」白名单直接声明传播：String.valueOf、Base64 的 decodeBuffer/decodeBufferToByteBuffer/decode、Class.getDeclaredMethod/getDeclaredConstructors/getConstructor、List.add、Constructor.newInstance、Method.invoke、Process.getInputStream、Scanner 构造与 next/nextLine、String.getBytes 等。
- **为什么白名单放基础 visitor**：passthrough 分析与 sink 反向发现共用同一个 CoreMethodAdapter，把白名单传播写在基类的 visitMethodInsn 里，两个阶段都能受益，避免各写一份。

## 触发条件

- 自建或改造基于 ASM 帧栈模拟的 Java 污点分析工具（gadgetinspector 及其衍生、JSP 马静态查杀器等），输入为 jar/class 或编译后的 JSP。
- 待分析代码存在构造器初始化对象后返回、通过集合/容器传递不可信数据、或依赖返回值污点跨方法传播的形态；JSP 马的 `new String(...)` 包装与 `ProcessBuilder(List)` 都是典型。
- 接受近似模拟的局限：不建模字段、不做精确指针分析，复杂控制流、异常路径与反射目标仍需人工复核。

## 利用步骤

1. 实现或复用 CoreMethodAdapter 式 visitor，维护 operandStack 与 localVariables 的污点槽。
2. 补丁一：visitMethodInsn 末尾判断 retSize==0、操作数栈非空且 resultTaint 非空时，把 resultTaint 并入栈顶槽。
3. 补丁二：visitInsn 的 ASTORE 分支给局部变量加 instruction 标记；visitMethodInsn 的 List.add 分支按接收者污点集中的标记回写对应局部变量。
4. 补丁三：visitInsn 的返回指令分支只保留 Integer 元素，过滤内部标记。
5. 预计算 JDK passthrough 并落盘，扫描时先加载；对常用传播方法维护白名单。
6. 用 gadget 链或 JSP 马样本对比修补前后的检出差异，确认 `new String` 和 List 传递两条路径不再漏报。

## PoC

无 PoC（方法论/工具改造卡）。最小机制伪代码：

```java
super.visitMethodInsn(opcode, owner, name, desc, itf);
// return new X(arg)：构造器无返回值，把污点并到调用后的栈顶对象上
if (retSize == 0 && operandStack.size() > 0
        && resultTaint != null && !resultTaint.isEmpty()) {
    operandStack.get(0).addAll(resultTaint);
}
```

```java
case Opcodes.ASTORE: {
    Set<Object> saved = operandStack.pop();
    localVariables.set(var, saved);
    Set<Object> mark = new HashSet<>();
    mark.add("instruction" + var);   // 记录对象来自局部变量 var
    localVariables.get(var).addAll(mark);
    break;
}
// List.add 时：解析接收者污点集中的 instructionN，把实参污点写回局部变量 N
```

## 变体与关联

- GadgetInspector 的整体挖链流程与其余改造（继承方法、路径爆炸、transient、动态代理等）见 [[code-analysis-vuln-discovery-gadgetinspector-taint-analysis-improvements]]。
- 同族 ASM 模拟执行抽取 sink 特征的工程做法见 [[code-analysis-sast-acaf-sink-demo-passthrough-feature-audit]]。
- 应用到 JSP Webshell 查杀与字符串常量还原见 [[code-analysis-sast-jsp-webshell-jasper-taint-reflection-string-emulation]]。
- 与 CodeQL/Tai-e 等成熟引擎对比：后者有库模型与指针分析，本卡的修补解决的是「纯字节码帧栈模拟」这一轻量路线的假阴性。
- 变体：`retSize==0` 修补同样适用于其他「无返回值但修改接收者」的方法（如 setter），但需要区分静态方法；集合回写可推广到 Map.put/List.addAll 等容器方法。

## 检测与防御

- 评估 SAST 工具时，针对构造器包装、集合传参、容器中转三种形态准备回归样本；只看「方法返回值污点」的工具在这些形态上会漏报。
- 修补后的模拟仍是近似执行，字段读写、异常路径、多线程与反射出的真实目标需要人工复核；白名单是召回与误报的平衡点，应随 JDK 版本维护。
- 从攻击面看，集合中转与 `new String` 包装是绕过简易污点扫描器的常见写法，检测规则应对这类形态单独建模。
