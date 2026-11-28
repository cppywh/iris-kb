---
id: code-analysis-sast-acaf-sink-demo-passthrough-feature-audit
title: ACAF 式 jar 包自动审计：漏洞 demo 经 ASM 模拟执行抽取 sink 特征 + 手工 passthrough 补链后匹配 Spring 入口污点
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: acaf-asm-sink-demo-passthrough-feature-audit
aliases:
- ACAF
- Auto Code Audit Framework
- 漏洞 demo 抽取 sink 特征
- addPassthrough 污点补链
- gadget-inspector 模拟执行审计
- Spring Boot jar 自动审计
tags:
- java
- sast
- asm
- taint-analysis
- spring-boot
- jar
- passthrough
- code-audit
- gadget-inspector
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:06:39+08:00'
  notes: 已对照原文与全部32张图核对：CoreMethodAdapter 模拟执行、params.getParameter 播种污点、getControllableArgIndex 按描述符倒推栈槽、VisitMethodInsnInfoResolver/CompositResolver 特征序列、url(1)/build(0)/newCall(1)/execute(0) 两套下标语义（特征下标不含this，passthrough 非static 0号是this）、CIDemo 4 sink 检出且 fake sink 无误报均与原文一致；图31/32 验证 fake sink 与 ssrf1_url 复杂参数。方法论卡无攻击 PoC；原文无受影响版本，未设 versions。未本地运行 ACAF 复现。
---

## 一句话结论

把用户手写的“漏洞 demo”当作 sink 特征模板：ASM 在字节码层模拟 JVM 执行、在约定的 `params.getParameter` 调用处播种污点，就能自动抽取“可控参数 → 真实触发方法”的调用序列（每条记录方法签名与需可控的参数下标）；gadget-inspector 的默认 passthrough 会把 builder 链的返回值错误地归因到 this，污点会在 `Request.Builder.build()` 前断掉，必须用 `addPassthrough` 手工声明返回值依赖的参数，才能得到完整的 `url → build → newCall → execute` 特征；审计时以 Spring controller 参数为 source、DFS 按序匹配整段特征，全部命中才报 sink，从而避免“只构造请求不执行”的误报。

## 原理

- **为什么可行**：jar 里只有字节码，ASM `MethodVisitor` 能逐条给出指令；gadget-inspector 的 `CoreMethodAdapter` 已实现操作数栈/局部变量表的模拟，只要给每个栈槽打上“来自哪个入参”的标记，就能在方法内近似执行字节码并跟踪污点流动，不需要源码。
- **特征抽取的输入约定**：框架要求用户实现 `Sink` 接口，把漏洞调用写进 `sinkMethod()`，并用 `ControllableParam.getParameter("x")` 获取可控参数（约定即“此处输入可控”）。因此抽取器只需访问 demo 类的 `sinkMethod` 方法体：`VulnTemplateSinkVisitor` 识别到该方法后交给 `VulnTemplateSinkMethodVisitor extends CoreMethodAdapter<Boolean>`，用 Boolean `true` 表示污点。
- **播种与记录**：在 `visitMethodInsn` 中，如果当前调用是 `ControllableParam.getParameter(...)`（按 owner/name/descriptor 判断），先 `super.visitMethodInsn` 模拟执行，再把操作数栈顶的返回值替换为 `true`（污点播种）。否则先用 `getControllableArgIndex(descriptor)` 解析方法描述符里的实参类型，从最后一个参数倒推各实参在操作数栈中的槽位，挑出含污点的实参下标；随后 `super.visitMethodInsn` 按 passthrough 规则模拟调用并计算返回值污点。只要存在可控实参，或返回类型非 void 且栈顶返回值是污点，就把 `(opcode, owner, name, descriptor, isInterface, controllableArgIndexList)` 作为一个 `VisitMethodInsnInfoResolver` 记入 `CompositResolver`；这些 resolver 的有序集合就是“漏洞特征”。
- **污点为什么断**：模拟 `Request.Builder.url(String)` 时，gadget-inspector 的默认 passthrough 认为返回值只与 0 号实参（实例方法的 this）相关，于是把 this 的污点当作返回值污点压栈；而 URL 字符串的污点在 1 号实参上，被忽略。下一步 `build()` 的实参 this 不带污点、返回值也不带污点，特征链停在 `url` 这一条。过短的特征会把“构造了 Request 但从未 `execute()`”的代码也命中为 SSRF，这正是 demo 驱动抽取必须开放人工 passthrough 修正的原因。
- **补链与两套下标**：重写 `Sink.addPassthrough(PassthroughRegistry)`，用反射 `Method` 对象声明“返回值依赖哪个参数”，例如 `urlMethod→1`、`buildMethod→0`、`newCallMethod→1`、`executeMethod→0`。注意语义差异：`addPassthrough` 遵循反射 Method 的参数语义，static 方法 0 号是第一个参数，非 static 方法 0 号是 this、1 号才是第一个参数；而特征里记录的 `controllableArgIndex` 是“显式参数从 0 开始”，与 static 无关。两者混用会错一位，把 this 与第一个参数对调。修正后污点沿 `url → build → newCall → execute` 连续传播，最终抽出 4 条特征，`execute` 才是真正的 sink。
- **审计匹配**：source 直接硬编码为 Spring controller 方法的参数（Spring Web 场景下 source 范围有限，无需像 CodeQL 那样自定义；sanitizer 与自定义 source 未实现）。`VulnDiscovery` 先发现 Spring 类并构建调用图，从 controller 方法做 DFS；`VulnMethodAdapter.visitMethodInsn` 用当前 resolver 匹配每条方法调用，`CompositResolver.resolve` 维护游标 `ind`：当前指令命中 `resolverList[ind]` 则 `ind++`，当 `ind == size` 时返回 true（全部特征按序命中）并输出调用栈。匹配是路径上的有序子序列而非相邻指令，中间可穿插任意业务方法。
- **边界**：本质是方法内的近似执行 + 方法间按特征序列匹配，不做精确指针分析，也不完整建模库语义；复杂 controller 参数类型（如 `java.net.URL` 形参）需要在 source 侧补充处理，否则会漏（原文示例中 `ssrf1_url(URL url)` 需要专门优化才能检出）。

## 触发条件

- 有目标 Spring Boot/Spring MVC 应用的 jar 或 war（无源码亦可），且存在可从外部参数流向危险 API 的代码面（示例为 SSRF；同一机制可换 demo 复用到命令执行、SQL 注入等）。
- 能编写并编译实现 `Sink` 接口的 demo 类，并理解目标 API 调用链以及每个方法“返回值依赖哪个参数”。
- 使用或复刻 ACAF 类框架（或自行在 gadget-inspector 的 `CoreMethodAdapter` 上封装 visitor 与 resolver），并为目标库补全缺失的 passthrough。
- 工具只能证明“可控参数按特征链到达 sink”，是否真正可利用仍需人工核实出站能力、协议限制与净化逻辑。

## 利用步骤

1. 写 sink demo：实现 `Sink`，在 `sinkMethod()` 中通过 `params.getParameter("url")` 标记可控参数，并调用目标危险 API（如 OkHttp 的 `url(...).build()` 与 `newCall(...).execute()`）。
2. 若默认 passthrough 导致断链（builder/fluent API 很常见），在 `addPassthrough(PassthroughRegistry)` 中为链上每个方法声明返回值依赖的入参下标；牢记非 static 方法的 0 号是 this。
3. 在 `ACAFConfigurer.addSink` 中注册 demo，用 `Launcher.launch(configurer, args)` 指定目标 jar 运行审计。
4. 阅读输出：每条 `detect vuln` 给出 sink 类与从 controller 到 sink 的调用栈；人工核对 controller 路由可达性、鉴权与参数可控性。
5. 对报出点用回连测试或本地复现确认；对未报出的可疑入口，检查是否因 passthrough 缺失或复杂参数未建模而漏报。

## PoC

无 PoC（方法论/工具卡）：原文给出的是框架实现与一次对示例项目的审计结果（4 个真实 SSRF sink 全部检出、fake sink 无误报），没有可直接对外部目标使用的攻击载荷。最小机制示意：

```java
// 特征抽取的关键语义（伪代码）
if (isGetParamMethod(owner, name, desc, isInterface)) {
    super.visitMethodInsn(...);          // 先按 JVM 语义模拟调用
    operandStack.get(0).add(true);       // 再把 getParameter 的返回值标为污点
} else {
    Set<Integer> controllable = getControllableArgIndex(desc); // 哪些实参带着污点
    super.visitMethodInsn(...);          // 按 passthrough 模拟，决定返回值污点
    if (!controllable.isEmpty() || (返回值非 void 且栈顶为污点)) {
        resolver.add(new VisitMethodInsnInfoResolver(..., controllable)); // 记录一条特征
    }
}
// 补链：非 static 0 号是 this，1 号才是第一个参数
registry.addPassthrough(urlMethod, 1);
registry.addPassthrough(buildMethod, 0);
registry.addPassthrough(newCall, 1);
registry.addPassthrough(execute, 0);
```

## 变体与关联

- 同源思路：GadgetInspector 用同一套 ASM 帧栈模拟挖反序列化 gadget（改造点见 [[code-analysis-vuln-discovery-gadgetinspector-taint-analysis-improvements]]）；CodeInspector 把 sink 特征硬编码进程序做 Spring Boot 审计，ACAF 的改进是把特征来源换成用户 demo 加手工 passthrough。
- 与规则型 SAST 对比：CodeQL 需要写 QL 并建模库 sink，且通常依赖源码；此类工具直接从 jar 字节码出发，适合反编译困难的项目。库模型补边思路可对照 [[code-analysis-sast-codeql-custom-taint-steps]] 与 [[code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection]]。
- 与 Tai-e/doop 等全程序污点分析对比：ACAF 是“sink 模板驱动 + 特征序列匹配”的轻量方案，不构建精确指针分析，召回与误报更依赖 passthrough 与 source 建模。
- SSRF 的具体 sink 清单见 [[code-analysis-sast-java-ssrf-five-http-client-sink-inventory]]；本卡关注的是如何让工具自动学到并匹配这类 sink 链。
- 变体：同一机制可换 demo 用于命令执行（Runtime/ProcessBuilder）、SQL 注入（Statement 拼接）等；复杂参数类型（URL/自定义对象）需要补充 source 侧建模。

## 检测与防御

- 防御方：这类工具揭示了“controller 参数 → HTTP 客户端/命令执行”的直连通路是高风险结构；对出站 HTTP 统一封装并做协议与主机白名单，禁止把用户输入直接喂给 `OkHttpClient`、`URL.openConnection` 等。
- 静态扫描盲区：builder/fluent API 的默认 passthrough 不可靠，缺少人工补链时特征过短或断链，既可能漏报也可能因短特征误报；评估 SAST 报告时应核对 sink 是否真的执行到最后一步（如 `execute()`）。
- 审计侧：以“特征序列全部命中”而非命中单个方法作为判定条件，并对 controller 可达性、鉴权与净化函数人工复核；复杂参数类型单独检查是否被 source 建模覆盖。
