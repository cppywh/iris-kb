---
id: code-analysis-vuln-discovery-javalang-ast-fastjson-jndi-gadget-scanner
title: javalang AST 扫描 jar 依赖：按 Fastjson AutoType 约束自动筛选 JNDI lookup Gadget 候选
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: javalang-ast-fastjson-jndi-gadget-scanner
aliases:
- Fastjson Gadget 自动挖掘
- javalang 语法树挖链
- jar 依赖 JNDI Gadget 扫描
- checkAutoType 约束筛选
- InitialContext lookup 检测
tags:
- java
- fastjson
- jndi
- gadget
- ast
- javalang
- static-analysis
- vulnerability-discovery
- jar-decompile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V838
  verified_at: '2026-11-16T01:37:58+08:00'
  notes: 已对照原文（xz.aliyun.com/news/10449）与13张图逐张核对：图01 main.py 函数骨架（command/jar_process/jar_decompile/javafile_generate/lookup_detect/class_declaration_generate/scanner_dir/scanner_file/save_results）；图02 argparse jar+operating_system；图03 jar_process 按 Windows/Linux/MacOS 拆分路径并 mkdir ./project/<jar>/file；图04/05 IDEA plugins 下 java-decompiler/lib/java-decompiler.jar；图06/07 scanner_dir 递归收集 .java；图08 scanner_file（无 InitialContext 直接 return、javalang.parse、黑名单、save_results('./scan_results/'+jar+'.txt')）；图09 fastjson checkAutoType 的 ClassLoader/DataSource/RowSet isAssignableFrom 检查与 auto type is not support 异常；图10 class_declaration_generate（ClassLoader 继承、DataSource/RowSet、构造检查）；图11 lookup_detect（MethodInvocation member=='lookup'、仅1参、Cast/MemberReference/This 或方法入参可控）；图12/13 main.py 跑 quartz.jar MacOS、246 个 Java 文件、命中 JNDIConnectionProvider 的 init/getConnection 并保存。卡片原理/步骤/示例结果均与原文一致。提示：图10 截图实际代码为『存在带参构造则保留』（与注释/正文『判断无参构造』相反，疑原文工具笔误），卡片按原文文字表述描述，复现时应以实际代码为准；此为原文自身问题，未改卡。dedup 仅自匹配，候选（codeql/tabby
    方法论、fastjson jdbc rowset/c3p0 利用链）均 related/new，非同链；dup-scan 无涉及 pair。非组件漏洞卡，未设 affected_versions。未验证点：未实际运行该扫描器。卡片未修改。
---

## 一句话结论

拿到目标应用的依赖 jar 后，可先用 IDEA 的 `java-decompiler.jar` 批量反编译出源码，再用 Python `javalang` 把 `.java` 解析成抽象语法树，按 Fastjson `checkAutoType` 的类约束（不继承 `ClassLoader`、不实现 `DataSource`/`RowSet`、有无参构造）过滤类声明，并检测方法体中是否出现 `InitialContext().lookup(可控变量)`，即可从大量依赖中自动筛出可尝试用于 Fastjson JNDI 注入的 Gadget 候选，再人工验证。

## 原理

- **为什么要自动筛**：Fastjson AutoType 历史 gadget 多来自依赖库中自带 JNDI `lookup` 调用的类（如 JDBC 连接池/数据源实现）。目标依赖几十上百个 jar 时，人工逐个读源码不现实；而 AST 能把「类继承/实现关系、构造函数、方法调用」变成可编程谓词。
- **Fastjson 的类约束**：`checkAutoType` 在加载类后会检查 `ClassLoader.class.isAssignableFrom(clazz)`、`DataSource.class.isAssignableFrom(clazz)`、`RowSet.class.isAssignableFrom(clazz)`，命中即抛 `autoType is not support`；此外实例化还要求类有可用构造（无参构造）。因此扫描时先按这三条硬约束过滤，能显著缩小候选。
- **JNDI sink 判定**：真正可被利用的候选需要在某个方法里调用 `InitialContext.lookup(参数)`，且参数可控（攻击者能通过 JSON 字段/方法入参影响）。先用字符串包含 `InitialContext` 做廉价预筛，再在 AST 上找 `MethodInvocation(member='lookup')`，要求恰好一个参数，且参数是 `Cast`/`MemberReference`/`This` 或来自方法入参——以「类属性与方法入参均视为可控」的简化假设替代完整数据流分析。
- **为什么简化假设够用**：该工具定位是「缩小范围给人工复核」，不是自动证明可利用；把字段和入参都当可控会引入误报，但不会漏掉需要人工判断的候选，后续再按实际 JSON 可控字段排除。
- **反编译与解析**：`jar_decompile` 用 IDEA 自带的 `java-decompiler.jar` 输出源码并解压；`javafile_generate`/`scanner_dir` 递归收集 `.java`；`scanner_file` 用 `javalang.parse` 建树，`class_declaration_generate` 过滤类，`lookup_detect` 深度优先遍历方法体找 `lookup` 调用；已知 gadget 黑名单用于去掉重复结果。
- **局限**：字符串预筛会漏掉通过反射/间接调用 `lookup` 的类；`javalang` 只做语法层解析，不做类型解析与数据流，变量可控性需人工确认；反编译失败或混淆会破坏源码结构。

## 触发条件

- 已获得目标应用依赖的 jar（源码/备份/CTF 附件/供应链泄露等）。
- 目标使用存在 AutoType 风险的 Fastjson 版本，或需要在给定依赖中寻找 JNDI gadget。
- 本机具备 Java 运行环境与 IDEA 的 `java-decompiler.jar`（或等价反编译器），Python 可安装 `javalang`。
- 扫描结果仅作候选，最终需结合目标 JSON 可控字段人工验证。

## 利用步骤

1. `python main.py <jar> <Windows|Linux|MacOS>`，按操作系统拆分 jar 路径并创建 `./project/<jar名>/file` 目录。
2. 用 `java -jar java-decompiler.jar <jar> <输出目录>` 反编译，`unzip` 解压得到 `.java` 源码。
3. 递归遍历目录收集所有 `.java` 文件。
4. 逐文件读取；不含 `InitialContext` 的源码直接跳过。
5. `javalang.parse` 建 AST；遍历 `ClassDeclaration`：排除继承 `ClassLoader`、实现 `DataSource`/`RowSet`、没有无参构造的类。
6. 对剩余类的每个方法声明调用 `lookup_detect`：深度优先找 `MethodInvocation.member == 'lookup'`，仅一个参数且参数为 `Cast`/`MemberReference`/`This` 或与方法入参同名。
7. 用已知 gadget 黑名单过滤后输出 `文件 + 方法名` 到 `scan_results/<jar名>.txt`，人工复核 `lookup` 参数是否可由 Fastjson JSON 字段控制。

## PoC

```python
from javalang.parse import parse
from javalang.tree import ClassDeclaration, MethodInvocation, Cast, MemberReference, This

def class_ok(node):
    if not isinstance(node, ClassDeclaration):
        return False
    if node.extends and node.extends.name == 'ClassLoader':
        return False
    ifaces = [i.name for i in (node.implements or [])]
    if 'DataSource' in ifaces or 'RowSet' in ifaces:
        return False
    return any(len(c.parameters) == 0 for c in node.constructors)

def lookup_hit(method):
    for _, node in method:
        if isinstance(node, MethodInvocation) and node.member == 'lookup' and len(node.arguments) == 1:
            arg = node.arguments[0]
            if isinstance(arg, This):
                return True
            if isinstance(arg, (Cast, MemberReference)):
                return True
    return False

tree = parse(open('SomeDataSource.java').read())
for path, node in tree:
    if class_ok(node):
        for m in node.methods:
            if lookup_hit(m):
                print(node.name, m.name)
```

示例结果：反编译 `quartz.jar` 后命中 `JNDIConnectionProvider` 的 `init` / `getConnection`（方法中存在对可控参数的 `lookup`），作为候选交由人工验证。

## 变体与关联

- [[code-analysis-vuln-discovery-codeql-java-gadget-chain-mining]]：同样从 sink 出发挖链，但 CodeQL 面向原生反序列化、需要建库与类型系统；本卡是轻量 AST 语法扫描，面向 Fastjson JNDI gadget 与 `checkAutoType` 约束。
- [[code-analysis-vuln-discovery-tabby-cpg-gadget-chain-mining]]：CPG/Neo4j 方案，精度更高但部署更重。
- 变体（sink）：把 `lookup` 换成 `connect`、`getConnection`、`newInitialContext`、`Runtime.exec`、`Class.forName` 等，可适配其他 gadget 家族。
- 变体（约束）：不同 Fastjson 版本 `checkAutoType` 黑名单/白名单不同，可把版本对应的黑名单类加入过滤条件。
- 关联：Fastjson JNDI 利用链（`JdbcRowSetImpl`/`JNDIConnectionProvider` 等）与 `InitialContext.lookup` sink 卡。
- 边界：反射/动态代理调用、字符串拼接后 `lookup`、反编译失败、依赖被裁剪时易漏报；误报需人工确认参数可控与类可实例化。

## 检测与防御

- 防御：升级 Fastjson 并关闭 AutoType，使用 `safeMode`；对 JNDI 做出站限制（禁止 `ldap://`/`rmi://` 远程 codebase 与远程类加载）；依赖清单治理，移除不必要的 JNDI 数据源实现。
- 检测：反序列化接口出现 `@type` 指向依赖库数据源类；JNDI 外连与 LDAP/RMI 请求；应用进程加载非预期依赖类。
- 工程：可把该 AST 扫描（类约束 + `lookup` 调用）接入依赖审计流水线，对新增 jar 自动产出 JNDI gadget 候选清单。
