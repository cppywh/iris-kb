---
id: code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection
title: CodeQL 数据流断点修复：AdditionalTaintStep 四类补边（getter/setter、Mapper、参数入对象、实例化）+ Partial flow 半程定位 + 官方 path-injection 规则的 guarded/sanitizer guard
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-additionaltaintstep-partialflow-path-injection
aliases:
- CodeQL 污点断点修复
- AdditionalTaintStep 四场景
- CodeQL Partial flow
- CodeQL 数据流中断
- path-injection 官方规则
- ContainsDotDotSanitizer
- inWeakCheck
- guarded 谓词
tags:
- codeql
- sast
- taint-tracking
- additional-taint-step
- partial-flow
- path-injection
- dataflow
- java
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V844
  verified_at: '2026-11-16T05:10:41+08:00'
  notes: 已对照 10300 原文全文与 28 张图逐项核对：四类 AdditionalTaintStep（getter/setter 的 getQualifier→ma、Mapper/Dao 的 getAnArgument→ma、setter 实参→getQualifier、ClassInstanceExpr 构造实参→cie）与原文代码逐行一致，img13/14 场景对应正确；Partial flow 的 import DataFlow::PartialPathGraph、不能与 PathGraph 共存、explorationLimit=5、hasPartialFlow 查询形态与原文一致；path-injection 的 PathCreation.getAnInput/guarded/controls(true/false)/inWeakCheck(startsWith/endsWith/isEmpty/equals 与 null 比较)/BoxedType+PrimitiveType isSanitizer/ContainsDotDotSanitizer 的 branch=false（img20/21/24）均一致；getAQlClass、edges+/polyCalls、overridesOrInstantiates、@kind problem 与 path-problem 的 select 形态也一致。dedup 复跑：仅自身自匹配 duplicate，最近邻 code-analysis-sast-codeql-custom-taint-steps cosine 0.9225 verdict=related/new，dedup_review 成立。staging md 与 knowledge 文件一致，无版本可设
---

## 一句话结论

写 CodeQL 污点查询时数据流最容易在四处断开——getter/setter 取值、MyBatis Mapper/Dao 调用、污染参数写进对象属性、`new` 实例化构造——用 `TaintTracking::AdditionalTaintStep` 按 `getQualifier`/`getAnArgument`/`ClassInstanceExpr` 逐类补边即可连通；断点位置未知时换 `DataFlow::PartialPathGraph` 的 `hasPartialFlow` + `explorationLimit` 看半程流来定位；读官方 path-injection 规则则要理解它的 `PathCreation.getAnInput` sink、`guarded`/`inWeakCheck` 条件过滤和 `ContainsDotDotSanitizer` 屏障守卫，否则会误读为什么某些"明显可控"的文件名没被报出来。

## 原理

- 污点引擎的默认边只覆盖赋值、调用返回等常规传播，不认识"对象与其 getter 返回值等价""setter 参数污染了对象""构造参数污染了新实例""框架 DAO 接口把参数带进 SQL"这些语义；规则作者必须在 `AdditionalTaintStep.step(src, sink)` 里手动补边。
- 四类高发断点与补法：
  1. **getter/setter 取值**：`src = ma.getQualifier()`（被调对象）、`sink = ma`（方法访问表达式），即对象→方法返回值；方法名匹配 `get%`/`set%` 或 `GetterMethod`/`SetterMethod`。
  2. **Mapper/Dao**：`src = ma.getAnArgument()`（方法实参）、`sink = ma`，限定条件是 `ma.getQualifier().getType().getName().matches("%Dao")` 或 `%Mapper`（MyBatis 接口名习惯）；XML namespace 指向的全限定名可作为进一步约束。
  3. **污染参数写入对象属性**：setter 的实参 → 被调对象，即 `src = ma.getAnArgument()`、`sink = ma.getQualifier()`；典型如 `t.setSceneKey(workNode.getSceneKey())` 后 `return t`，不加此步从 source 到 sink 无路径。
  4. **实例化断开**：`src = cie.getAnArgument()`、`sink = cie`（`ClassInstanceExpr`），如 `new UploadFile(req)` 后把对象传给 `systemService.uploadFile()`；不加此步数据流止步于构造表达式。知道大概断点时可加 `cie.getTypeName().toString() = "UploadFile"` 缩小范围。
- **Partial flow 定位断点**：`import DataFlow::PartialPathGraph`（不能与 `import DataFlow::PathGraph` 共存，否则查不出结果），在 Configuration 里 `override int explorationLimit() { result = 5 }` 控制探索深度，查询用 `conf.hasPartialFlow(source, sink, _)`；`hasPartialFlow` 配 PartialPathGraph、`hasFlowPath` 配 PathGraph。调用链过长时先截短 source/sink（只查前半段）或加 sanitizer 收敛输出。
- **官方 path-injection 规则**（`TaintedPathConfig`）：
  - sink：`exists(Expr e | e = sink.asExpr() | e = any(PathCreation p).getAnInput() and not guarded(e))`——`PathCreation.getAnInput()` 收集常见文件操作方法的文件名实参。
  - `guarded(e)`：`exists(PathCreation p | e = p.getAnInput())` 且 `cb.getCondition().getAChildExpr*() = c`、`c = e.getVariable().getAnAccess()`、`cb.controls(e.getBasicBlock(), true)`——即文件名的分支判断与传入 File 的基本块受同一条件控制；`controls` 传 `false` 对应判断取反（`!`）的分支。
  - `inWeakCheck(c)`：排除 `startsWith/endsWith/isEmpty/equals` 这类"弱检查"以及 `== null`/`!= null` 判断——这些不构成路径穿越的防护。
  - `isSanitizer`：`BoxedType` 与 `PrimitiveType` 类型直接清洗。
  - `isSanitizerGuard`：`ContainsDotDotSanitizer` 把 `sourceFilename.contains("..")` 为 **false** 分支视为安全（`checks(e, branch)` 中 `e = ma.getQualifier()`、`branch = false`）。
- 应用到真实项目：把 source 从工具方法参数改为 `@RequestMapping` 方法上的 `HttpServletRequest` 参数、sink 改为业务 `uploadFile(UploadFile)` 的参数，再补上实例化边即可检出 Controller→工具类的完整上传链。

## 触发条件

- 使用 CodeQL for Java（VS Code 插件或 CLI）编写或调试自定义污点查询，且查询在已知可达的调用链上无结果（漏报）。
- 目标是已建好数据库的 Java 项目源码。

## 利用步骤

1. 用 `getAQlClass()` 确认真实 QL 类型再写谓词（`select e, e.getAQlClass()`），避免凭印象套类名。
2. 先跑一次不加额外步骤的查询，确认断点现象（典型是路径到某个变量/表达式就停）。
3. 按四类断点逐一尝试 `AdditionalTaintStep`：getter/setter、Mapper/Dao、参数→对象、实例化；未知断点位置时用 Partial flow（`explorationLimit` 先 5，必要时截短链）。
4. 用 `edges+(entry, target)` 与 `polyCalls` 查方法 A→G 的调用端点路径、`overridesOrInstantiates*` 找接口实现，辅助确认链是否真实存在。
5. 读官方 path-injection 时按 `PathCreation` → `guarded`/`inWeakCheck` → `isSanitizer`/`isSanitizerGuard` 逐层核对 sink 为何被过滤或保留；自用可注释 `guarded` 换取更多候选（代价是误报）。
6. 查询元数据注意：路径查询 `@kind path-problem` + `select element, source, sink, string`，问题查询 `@kind problem` + `select element, string`，且 `@kind problem` 不要 `import DataFlow::PathGraph`，否则报 INVALID_RESULT_PATTERNS。

## PoC

```ql
// 1) getter/setter：对象 <-> 方法访问
class GetSetTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node src, DataFlow::Node sink) {
    exists(MethodAccess ma |
      (ma.getMethod() instanceof GetterMethod or ma.getMethod() instanceof SetterMethod
       or ma.getMethod().getName().matches("get%") or ma.getMethod().getName().matches("set%"))
      and src.asExpr() = ma.getQualifier()
      and sink.asExpr() = ma
    )
  }
}

// 2) Mapper/Dao：实参 -> 调用结果
class MapperTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node src, DataFlow::Node sink) {
    exists(MethodAccess ma |
      (ma.getQualifier().getType().getName().matches("%Dao")
       or ma.getQualifier().getType().getName().matches("%Mapper"))
      and src.asExpr() = ma.getAnArgument()
      and sink.asExpr() = ma
    )
  }
}

// 3) setter 实参 -> 被调对象
class SrcTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node src, DataFlow::Node sink) {
    exists(MethodAccess ma |
      (ma.getMethod() instanceof SetterMethod or ma.getMethod().getName().matches("set%"))
      and src.asExpr() = ma.getAnArgument()
      and sink.asExpr() = ma.getQualifier()
    )
  }
}

// 4) 实例化：构造实参 -> 新实例
class InstanceTaintStep extends TaintTracking::AdditionalTaintStep {
  override predicate step(DataFlow::Node src, DataFlow::Node sink) {
    exists(ClassInstanceExpr cie |
      // cie.getTypeName().toString() = "UploadFile"
      src.asExpr() = cie.getAnArgument() and sink.asExpr() = cie
    )
  }
}
```

```ql
// Partial flow：定位断点
import DataFlow::PartialPathGraph

override int explorationLimit() { result = 5 }

from MyTaintTrackingConfiguration conf, DataFlow::PartialPathNode source, DataFlow::PartialPathNode sink
where conf.hasPartialFlow(source, sink, _)
select sink, source, sink, "Partial flow from unsanitized user data"
```

```ql
// path-injection 的屏障守卫
class ContainsDotDotSanitizer extends DataFlow::BarrierGuard {
  ContainsDotDotSanitizer() {
    this.(MethodAccess).getMethod().hasName("contains") and
    this.(MethodAccess).getAnArgument().(StringLiteral).getValue() = ".."
  }
  override predicate checks(Expr e, boolean branch) {
    e = this.(MethodAccess).getQualifier() and branch = false
  }
}

override predicate isSanitizerGuard(DataFlow::BarrierGuard guard) {
  guard instanceof ContainsDotDotSanitizer
}
```

## 变体与关联

- 关联：[[code-analysis-sast-codeql-custom-taint-steps]]（另一种补边思路：`TaintPreservingCallable` 与 `dataExtensions` 库模型，适合标准库/第三方库的固定方法，不与本文的手写 step 冲突）。
- 关联：[[code-analysis-sast-codeql-n1ght-jar-controller-interface-sink]]、[[code-analysis-sast-codeql-tabby-controller-sink-callchain]]（同样从 Controller 入口出发的 CodeQL 实战）。
- 变体：source 常写两类——某方法的第一参数（加 `getDeclaringType().hasQualifiedName` 限定）或某实例化的全部参数（`ClassInstanceExpr.getAnArgument()` + 类名 + 调用者方法名）；sink 加 `getEnclosingCallable().hasName()` 缩小查询范围以提速。
- 边界：`AdditionalTaintStep` 是全局生效的，边加得越宽误报越多；Partial flow 只用于调试定位，不能作为最终结论；`guarded` 的保守程度依项目而定，关掉它需要人工复核被过滤的路径。

## 检测与防御

- 检测/优化：规则上线前用 Partial flow 确认每类补边确实连通了真实调用链，再用已知漏洞样本回归；保持 `AdditionalTaintStep` 的作用域尽量窄（加类型名/方法名约束）。
- 防御视角：数据流补边只影响查询，不改代码；对应修复仍是文件路径参数的白名单与规范化（拒绝 `..`、限制目录），SDK 侧的 `startsWith`/`equals`/`isEmpty` 不能替代规范化。

## 备注

原文为 CodeQL 进阶教程（另有语法技巧：`getAQlClass`、缩小 isSink 范围、`edges+`/`polyCalls` 调用端点、`overridesOrInstantiates` 找接口实现、`@kind problem/path-problem` 的 select 形态），核心是 AdditionalTaintStep 四场景补边、Partial flow 与官方 path-injection 规则拆解；文中 28 张图展示断点位置、补边前后查询结果对比与真实项目 Controller→上传工具类的修复过程。
