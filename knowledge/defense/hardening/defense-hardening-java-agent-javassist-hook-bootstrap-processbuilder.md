---
id: defense-hardening-java-agent-javassist-hook-bootstrap-processbuilder
title: Java Agent + Javassist hook Bootstrap 系统类 ProcessBuilder.start：先触发类加载再 retransform，注入代码调用 agent 类需 appendToBootstrapClassLoaderSearch
type: scenario
domain: defense
path: defense/hardening
technique: java-agent-javassist-hook-bootstrap-class
aliases:
- Javassist hook ProcessBuilder
- RASP Javassist 实现
- retransformClasses 系统类 hook
- appendToBootstrapClassLoaderSearch 双亲委派
- ClassFileTransformer insertBefore
- premain hook rt.jar 类
tags:
- java
- rasp
- javassist
- instrumentation
- bytecode
- hook
- bootstrap-classloader
- hardening
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V725
  verified_at: '2026-11-14T03:46:10+08:00'
  notes: 已对照原文与12图核对：ProcessBuilder.start hook 流程（premain 先 new ProcessBuilder 触发加载→getAllLoadedClasses→addTransformer(true)+retransformClasses）、insertBefore 判断 $0.command.get(0).equals("cmd") 返回 null、12图实跑输出 chdir 目录→Dangerous....→ProcessBuilder 对象→getInputStream() NPE，均与卡一致；11图确认 premain 由 AppClassLoader 加载，appendToBootstrapClassLoaderSearch 与 -Xbootclasspath/a 作为 Bootstrap 类引用 agent 类时的解法与原文 373-380 行一致（原文 demo 本身未用，卡已按条件表述）。防御向定位 defense/hardening 与既有两张 RASP 卡一致，恰当。dedup 除自身外全部 related（ASM 版 RASP、sink 通防、各类 agent 内存马），非同一链，无删卡。未验证点：PoC 未本机复跑；原文为教学文，无受影响版本，不设 versions。
---

## 一句话结论

用 `premain` agent 做最小 RASP 时，目标若是 rt.jar 中由 Bootstrap 加载的系统类（如 ProcessBuilder），必须先主动触发该类加载（`new ProcessBuilder()`）再 `getAllLoadedClasses` + `retransformClasses`，否则遍历不到；`ClassFileTransformer` 里用 Javassist 对 `start()` `insertBefore` 检查 `$0.command.get(0)`，命中即 `return null` 阻断。若注入代码需要调用 agent 自身类（AppClassLoader 加载），Bootstrap 加载的类解析不到，需 `inst.appendToBootstrapClassLoaderSearch(new JarFile(agentJarPath))` 把 agent jar 追加进 Bootstrap 搜索路径（或启动参数 `-Xbootclasspath/a`）。

## 原理

- **premain 与类加载**：`premain(String, Instrumentation)` 在 main 之前运行；agent 类默认由 AppClassLoader 加载，而 ProcessBuilder 位于 rt.jar、由 BootstrapClassLoader 加载。
- **系统类惰性加载**：JVM 不会一开始就加载 rt.jar 中所有类。若 `getAllLoadedClasses()` 遍历时 ProcessBuilder 尚未加载，`className.equals("java.lang.ProcessBuilder")` 判断永远不命中、transform 不触发。解决：在遍历前 `new ProcessBuilder()` 主动加载该类（或直接 hook 其调用方保证已加载）。
- **retransform 已加载类**：对已加载类调用 `inst.addTransformer(transformer, true)` + `inst.retransformClasses(aClass)`，transformer 才能重新处理其字节码；对新加载类 addTransformer 后自动生效。
- **Javassist 改写**：`ClassPool.getDefault().get("java.lang.ProcessBuilder")` → 取名为 `start` 的 CtMethod → `insertBefore("if ($0.command.get(0).equals(\"cmd\")){ ... return null; }")` → `toBytecode()` 返回给 transformer。特殊变量 `$0` 是 this（实例方法的第一个局部变量槽），`$1...` 是参数，`$$` 是全部参数；`$0.command` 即读取 ProcessBuilder 实例的 command 列表。
- **为什么 return null 能阻断**：`start()` 返回 Process，注入代码在命令为 cmd 时 `return null`（且打印 Dangerous），调用方拿到 null 后继续 `getInputStream()` 抛出 NPE——原命令没有真正执行，实现最小拦截；实际 RASP 应抛 SecurityException 更清晰。
- **双亲委派问题**：Bootstrap 加载的类在解析符号引用时只向上（Bootstrap/Ext）查找，看不到 AppClassLoader 中的 agent 类；若 insertBefore 的代码里直接调用 agent 自定义静态方法（例如 `Hook.check(...)`），会 `NoClassDefFoundError`。OpenRASP 的解决方案是用 `Instrumentation.appendToBootstrapClassLoaderSearch(new JarFile(agentJarPath))` 把 agent jar 加入 Bootstrap 搜索路径，使 Bootstrap 能加载到该 jar 中的类；等价手段是启动参数 `-Xbootclasspath/a:agent.jar`。
- **Javassist 其它能力**：`ExprEditor` + `MethodCall`/`ConstructorCall` 可在方法体内按被调方法名替换调用（`m.replace("System.out.println($$);")`），适合做调用点级插桩；CtClass 的 `setBody/insertBefore/insertAfter` 用于方法级改写，`writeFile` 落盘、`toClass` 加载。

## 触发条件

- 需要在不改业务源码前提下 hook JVM 系统类/第三方类的方法（自建 RASP、AWD 通防、诊断 agent）。
- 目标 JVM 允许 `-javaagent`（或 attach），`Can-Retransform-Classes: true`。
- 目标是已加载的可修改（非 native）方法；native 方法（如 UnixProcess.forkAndExec）无法用该方式改字节码。
- 若注入逻辑引用 agent 自定义类，agent jar 需进入 Bootstrap 搜索路径。

## 利用步骤

1. 编写 agent 入口 `premain(String, Instrumentation)`：先 `new ProcessBuilder()` 主动加载目标类（或验证 getAllLoadedClasses 已包含）。
2. 遍历 `inst.getAllLoadedClasses()`，对 `java.lang.ProcessBuilder` 且 `isModifiableClass` 的类 `addTransformer(new TransformerDemo(), true)` 并 `retransformClasses`。
3. Transformer 用 Javassist 对 `start` 方法 `insertBefore` 检查逻辑：`$0.command.get(0).equals("cmd")` 时打印并 `return null`（或抛 SecurityException）。
4. 打包 agent jar：MANIFEST 声明 `Premain-Class`、`Can-Redefine-Classes: true`、`Can-Retransform-Classes: true`（maven-assembly 打 fat jar）。
5. 以 `java -javaagent:agent.jar -jar app.jar` 启动；观察 hook 前后同一命令执行差异（hook 后 Dangerous + NPE 即拦截成功）。
6. 若注入代码调用 agent 类报 NoClassDefFoundError，在 premain 里 `inst.appendToBootstrapClassLoaderSearch(new JarFile(<agent jar 绝对路径>))`，或启动时加 `-Xbootclasspath/a`。

## PoC

```java
public static void premain(String agentArgs, Instrumentation inst) throws Exception {
    ProcessBuilder processBuilder = new ProcessBuilder(); // 先触发 rt.jar 类加载
    Class[] classes = inst.getAllLoadedClasses();
    for (Class aClass : classes) {
        if (aClass.getName().equals("java.lang.ProcessBuilder") && inst.isModifiableClass(aClass)) {
            inst.addTransformer(new TransformerDemo(), true);
            inst.retransformClasses(aClass);
        }
    }
}
```

```java
public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                        ProtectionDomain pd, byte[] classfileBuffer) {
    if (!className.equals("java/lang/ProcessBuilder")) return null;
    ClassPool cp = ClassPool.getDefault();
    CtClass ctClass = null;
    try {
        ctClass = cp.get("java.lang.ProcessBuilder");
        for (CtMethod method : ctClass.getMethods()) {
            if (method.getName().equals("start")) {
                method.insertBefore("if ($0.command.get(0).equals(\"cmd\")){" +
                        " System.out.println(\"Dangerous....\"); return null; }");
                break;
            }
        }
        return ctClass.toBytecode();
    } finally {
        if (ctClass != null) ctClass.detach();
    }
}
```

```text
# 打包：MANIFEST 需 Premain-Class / Can-Redefine-Classes / Can-Retransform-Classes
java -javaagent:AgentMemory-1.0-SNAPSHOT-jar-with-dependencies.jar -jar AgentMemory-1.0-SNAPSHOT.jar
# hook 后输出 Dangerous....，随后 getInputStream() 空指针（命令被 return null 阻断）
```

说明：PoC 为原文实验代码（未在本机执行）。

## 变体与关联

- 已有覆盖：完整 RASP 工具链与六类 sink hook 见 [[defense-hardening-java-rasp-sink-hookpoints-limits]]；ASM visitCode 实现方式与局部变量下标规则见 [[defense-hardening-rasp-asm-visitcode-hook-localvar-index]]；本卡聚焦 Javassist 最小 hook、Bootstrap 系统类加载时机与 `appendToBootstrapClassLoaderSearch` 跨类加载器问题。
- 变体：Javassist `ExprEditor`/`MethodCall.replace` 替换方法体内调用；hook Runtime.exec/ProcessImpl 等其它 sink；native 方法不可 hook（见 sink 卡盲区）。
- 关联：Agent 改写认证/业务逻辑的攻击侧用法见 [[web-java-classloader-asm-retransform-auth-bypass]]；agent 内存马见 classloader 目录卡。
- 边界：目标类未加载且未主动触发、native 方法、JDK 版本不支持 retransform、agent jar 未在 Bootstrap 搜索路径且注入代码引用 agent 类时失败。

## 检测与防御

- 检测：JVM 启动参数出现 `-javaagent`/`-Xbootclasspath/a`；运行期 ProcessBuilder/ProcessImpl 等类的 retransform 痕迹（JVMTI/agent 日志）；hook 后命令执行突然返回 null/NPE 的业务异常。
- 防御：生产环境限制可加载 agent（签名校验、启动参数基线）；RASP 自身代码与配置最小权限；对 -javaagent 与异常 retransform 做监控。
