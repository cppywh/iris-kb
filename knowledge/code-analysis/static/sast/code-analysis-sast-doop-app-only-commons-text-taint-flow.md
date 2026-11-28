---
id: code-analysis-sast-doop-app-only-commons-text-taint-flow
title: doop app-only + information-flow 规则改造识别 Commons Text CVE-2022-42889 污点流（replace → ScriptStringLookup → ScriptEngine.eval）
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: doop-app-only-commons-text-taint-flow
aliases:
- doop 污点分析
- doop app-only 模式
- information-flow 信息流分析
- ScriptStringLookup sink
- StringSubstitutor.replace source
- Soufflé datalog 规则定制
- text4shell 静态检测
tags:
- doop
- souffle
- datalog
- java
- sast
- taint-analysis
- pointer-analysis
- commons-text
- text4shell
- code-audit
cve:
- CVE-2022-42889
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V798
  verified_at: '2026-11-15T03:20:55+08:00'
  notes: 已对照原文与全部9张图核对：图01 doop 架构（Soot/WALA→Jimple→Facts→Soufflé）、图02 ScriptStringLookup.lookup 的 key.split(":",2)+ScriptEngine.eval sink、图03/04 StringSubstitutor.replace→resolveVariable→InterpolatorStringLookup→ScriptStringLookup→eval 调用栈、图05 datalog 示例、图06/07 自定义 TestctxTaintedClassAnnotation 注解与打在 StringSubstitutor 上、图08 resolveVariable 污点变量、图09 AppTaintedVar.csv 输出；规则片段（EntryPointClass/MockObject/Param_Annotation/LeakingSinkMethodArg/BaseToRetTaintTransferMethod split/OptTaintedtransMethodInvocationBase/MaytaintedInvocationInfo/MaytaintedTypeForReturnValue/VarIsTaintedFromVar/LeakingSinkVariable）与命令行、LeakingTaintedInformation.csv 示例均与原文一致。CVE 字段 CVE-2022-42889 与所检测漏洞一致；原文只用于 PoC 的 commons-text 1.9，未给受影响区间，不设 affected_versions。dedup 最近候选均为其他框架检测卡或利用卡（Tai-e 0.8588、commons-text 利用 0.8224，verdict new），doop/Soufflé 路线为库内首张，判新增成立；dup-scan 无涉及 pair。图03与图04内容重复，不影响核对。
---

## 一句话结论

在 doop 的 `--app-only --information-flow` 模式下，把 Commons Text 的 `StringSubstitutor.replace` 参数定义为 source、`ScriptEngine.eval` 定义为 sink，并补齐 `String.split` 污点转移与 app-only 下被 opaque 化的 JDK 方法相关规则后，doop 能从 jar 中自动输出 `StringSubstitutor.replace → InterpolatorStringLookup/ScriptStringLookup.lookup → ScriptEngine.eval` 的污点流，复现 CVE-2022-42889（Text4Shell）的可达链。

## 原理

- **doop 架构**：groovy 脚本把 fact-generator（Soot/WALA 解析字节码 → Jimple IR → facts 文件）与 Datalog 分析引擎（Soufflé，早期 LogicBlox）粘合起来，分析规则是 `.dl` 关系推导；支持 context-insensitive、1-call-site-sensitive 等策略，addons 提供信息流、Spring、反射支持。污点分析建立在指针分析结果之上，并依赖预置的污点转移函数（如 `StringBuilder.append`、`String.charAt`、`Map.entrySet` 等）。
- **app-only 模式**：doop 把 `!ApplicationMethod(?signature)` 加入 `isOpaqueMethod`，分析不进入 JDK 类，速度大幅提升；但代价是挂在 JDK 方法上的预置污点转移函数无法参与传播，需要自定义规则把相关调用重新纳入数据流，否则链会在 JDK 边界断掉。
- **漏洞链（CVE-2022-42889）**：Commons Text 的字符串插值 `StringSubstitutor.replace` 会解析 `${prefix:name}`；`script:` 前缀由 `ScriptStringLookup` 处理，它把 key 按 `split(":", 2)` 拆成引擎名与脚本，再调用 `ScriptEngineManager.getEngineByName(...).eval(script)`——脚本内容即攻击者可控输入，构成 RCE。链上的关键节点包括接口/抽象类 cast、`String.split` 的词法处理等，正好用于检验规则改造。
- **规则缺口**：现有转移函数表没有 `String.split(String,int)`；且 source/sink 两侧都可能是 JDK 或自定义注解标注的类，在 app-only 下被当作 opaque，需要重写 `LeakingSinkVariable` 等关系才能识别。

## 触发条件

- 具备 doop 运行环境（类 Unix、cmake 编译 Soufflé、gradle 构建 doop）与待分析的 Java 字节码（jar）。
- 使用 `--app-only --information-flow` 分析模式，`--platform java_8` 等平台参数与目标匹配。
- 能定义/标注 source（自定义注解或复用业务入口）与 sink，并接受在 app-only 下补充自定义 Datalog 规则。
- 目标 classpath 含 Commons Text（存在可疑插值调用）时才有检出意义。

## 利用步骤

1. 准备 doop 并编译 Soufflé；以 `-a context-insensitive --app-only --information-flow spring --fact-gen-cores 4 -i commons-text.jar --platform java_8 --stats none` 作为基线命令。
2. 标注 source：在 Commons Text 源码中自定义空注解 `TestctxTaintedClassAnnotation`、`TestctxTaintedParamAnnotation`（`@Retention(RUNTIME) @Target(...)`），打在 `StringSubstitutor` 类与 `replace` 方法参数上，重新编译打包为 jar（也可改造规则复用现有 Spring 注解入口，避免改源码）。
3. 规则增加入口与 mock：`EntryPointClass(?type) :- Type_Annotation(?type, "org.apache.commons.text.TestctxTaintedClassAnnotation")`；`MockObject(?mockObj, ?type) :- ... 同类规则`；在 `VarPointsTo` 的参数污点规则中加入自定义参数注解。
4. 定义 sink：`LeakingSinkMethodArg("default", 0, method) :- isMethod(method), match("<javax.script.ScriptEngine: java.lang.Object eval[(].*[)]>", method).`
5. 补转移函数：`BaseToRetTaintTransferMethod("<java.lang.String: java.lang.String[] split(java.lang.String,int)>").`
6. app-only 适配：定义 `OptTaintedtransMethodInvocationBase` 覆盖 `_VirtualMethodInvocation`/`_SpecialMethodInvocation`；用 `MaytaintedInvocationInfo`、`MaytaintedTypeForReturnValue` 求返回类型；在 `VarIsTaintedFromVar` 中结合 `BaseToRetTaintTransferMethod` 传播；重定义 `LeakingSinkVariable` 以识别 opaque 的 sink 调用。
7. 运行分析，查看结果集：`LeakingTaintedInformation.csv` 给出 source-sink 流，`AppTaintedVar.csv` 列出被污染变量，必要时结合 `CallGraphEdge.csv` 还原调用图。

## PoC

```text
doop -a context-insensitive --app-only --information-flow spring \
     --fact-gen-cores 4 -i docs/commons-text.jar --platform java_8 --stats none
```

关键 Datalog 规则（节选）：

```prolog
LeakingSinkMethodArg("default", 0, method) :-
  isMethod(method), match("<javax.script.ScriptEngine: java.lang.Object eval[(].*[)]>", method).

BaseToRetTaintTransferMethod("<java.lang.String: java.lang.String[] split(java.lang.String,int)>").

OptTaintedtransMethodInvocationBase(?invocation, ?tomethod, ?ctx, ?base) :-
  ReachableContext(?ctx, ?inmethod),
  Instruction_Method(?invocation, ?inmethod),
  ( _VirtualMethodInvocation(?invocation, _, ?tomethod, ?base, _);
    _SpecialMethodInvocation(?invocation, _, ?tomethod, ?base, _) ).

VarIsTaintedFromVar(?type, ?ctx, ?ret, ?ctx, ?base) :-
  mainAnalysis.OptTaintedtransMethodInvocationBase(?invocation, ?method, ?ctx, ?base),
  MaytaintedTypeForReturnValue(?type, ?ret, ?invocation),
  BaseToRetTaintTransferMethod(?method).
```

`LeakingTaintedInformation.csv` 输出示例：

```text
default default <<immutable-context>>  <org.apache.commons.text.lookup.ScriptStringLookup: java.lang.String lookup(java.lang.String)>/javax.script.ScriptEngine.eval/0  <org.apache.commons.text.StringSubstitutor: java.lang.String replace(java.lang.String)>/@parameter0
```

## 变体与关联

- source 标注方式：改源码加自定义注解（本案例，对原生规则侵入小但需重打包）vs 把规则映射到现有入口（Spring `@RequestParam/@RequestBody` 等）。
- 引擎变体：Soufflé 与旧 LogicBlox 规则差异；分析策略可用 1-call-site-sensitive 提高精度但耗时。
- 同类污点检测卡：Tai-e 检测 Log4Shell（另一个框架的 source/sink/transfer 补齐）、CodeQL 自定义 taint steps；本卡补充 doop/Soufflé 路线。
- 关联：[[web-java-component-commons-text-cve-2022-42889-base64decoder-filter-bypass]]（漏洞本身与利用/绕过细节）、[[code-analysis-sast-taie-log4shell-taint-detection]]（同类 Java 污点检测方法）、[[code-analysis-sast-codeql-custom-taint-steps]]（CodeQL 侧自定义转移）。

## 检测与防御

- 该卡属于检测侧能力：把 Java 依赖的插值/脚本类 sink 纳入 SAST 规则，在 DevSecOps 中做增量扫描；app-only 模式是精度/速度取舍，结果仍需人工确认可达性与输入可控性。
- 对 Commons Text：升级到修复版本或禁用 `script:` 等危险插值器，避免把外部输入直接传入 `StringSubstitutor.replace`；这正是该污点流要拦截的根因。
- 规则维护：补充常用字符串处理（split/substring/format 等）的污点转移，否则链容易在 JDK 边界截断；对 sink 类被 opaque 的情况需重写 LeakingSinkVariable。
