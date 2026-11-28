---
id: code-analysis-sast-php-ast-magic-method-callgraph-taint-ctf
title: PHP 混淆大文件 POP 链自动定位：AST 调用图补充 __call/__invoke 动态分发 + 方法内变量污点状态找 __destruct→readfile
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: php-ast-magic-method-callgraph-taint
aliases:
- SCTF 2021 FUMO on the Christmas tree
- PHP 混淆代码 AST 调用图
- __call extract 动态分发
- __invoke call_user_func 分发
- __destruct source readfile sink
- php-parser 调用链
- PHP 魔术方法 POP 链定位
tags:
- php
- ast
- callgraph
- taint-analysis
- magic-methods
- sast
- ctf
- php-parser
- go
- obfuscation
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V852
  verified_at: '2026-11-16T08:16:23+08:00'
  notes: 已对照原文与3图核对：__call extract硬编码ubDp6k8s→WszxymT（图01）、__invoke base64_decode('TFVsbnBw')='LUlnpp'取RwGAFc8G（图02）、AST→callgraph→打印调用栈流程（图03）与卡片一致；工具为Go+VKCOM/php-parser（LuckyC4t/sctf-fumo-tree-go）；原文无flag/可运行代码，PoC为算法骨架、confidence=medium合理；无版本信息未set-versions
---

## 一句话结论

面对十几万行、类与方法名随机化的 PHP 混淆文件（source 为 `__destruct`、sink 为 `readfile`），先 grep 定出 source/sink，再用 `php-parser` 遍历 AST 按「当前类方法 → 被调方法」建**方法级调用图**，对 AST 里找不到的直接调用分别补充 `__call`（`extract` 硬编码方法名）与 `__invoke`（`call_user_func` 传入对象的参数键经 `base64_decode` 对应）两类动态分发边，同时沿方法体做轻量变量污点状态传播（参数可控、赋值传播、sanitizer 置脏），最后从 `__destruct` BFS 到 `readfile` 即得可利用的魔术方法链。

## 原理

- **AST 没有过程间信息**：单看一个方法能很快找到 `readfile` 的 `FunctionCall` 节点，但 source 到 sink 往往跨多个类/方法；需要在 AST 之上补一层方法级 call graph，逐方法做「方法名 → ClassMethod/Function 定义」的绑定。
- **直接调用**：`@$this->QsIFY2PS->xly0ZQT($Q0CGxlEy);` 这类调用，直接在 AST 中找名为 `xly0ZQT` 的 `ClassMethod` 节点，找到就从当前 ClassMethod 建一条 call 边指向它（不细到调用行，方法级足够）。
- **`__call` 动态分发**：`@$this->oS9D89Gt->Ws2xymT($NOCGzO);` 中找不到 `Ws2xymT` 方法的定义，说明走了 `__call`。该题 `__call` 的形态固定为 `extract([$name => '<硬编码方法名>'])` + `is_callable/call_user_func([$this->obj, $变量], ...)`：`extract` 以运行时方法名 `$name` 为键创建变量，值为硬编码字符串，后续用它作 `call_user_func` 的第二个元素。因此把 `extract` 中的硬编码字符串当作真正目标方法名去查找，并为「调用点 → `__call` → 目标方法」补边；还需确认 `extract` 创建的变量确实在后续调用中被使用（原文提示“要确保创建的变量被用到了”）。
- **`__invoke` 动态分发**：`@call_user_func($this->WHB5xkK7, ['LUlnpp' => $RwGAFc8G]);` 第一个参数是对象，类中定义了 `__invoke($value)`：函数体 `$key = base64_decode('TFVsbnBw'); @$this->pXN0KGp4->Voq6KNXH($value[$key]);`。`base64_decode('TFVsbnBw')` 得到 `LUlnpp`，即 `call_user_func` 第二参数数组的键，于是被调对象实际拿到的参数是 `$value['LUlnpp'] = $RwGAFc8G`。据此把 `call_user_func` 调用点连到该类的 `__invoke`，并确认 `base64_decode` 的参数等于调用点数组键的 base64 编码。
- **轻量污点传播**：建图时同步遍历方法体，为每个方法维护「变量名 → 是否可控」状态 Map（本题变量都只在方法内使用，无全局变量）：
  - 参数默认可控（有 call 边的路径参数都可控）；
  - `$b = $a` 直接复制状态；
  - `$b = foo($a)` 若 `foo` 属于 sanitizer（作者选 `crypt`/`md5`/`sha1`/`base64_encode`）则 `$b` 置为不可控，否则按可控处理；
  - 引用了未定义变量的状态视为不可控。
  只有调用点的参数变量状态为可控时才建 call 边，这样最终图中每条边都隐含“参数可控”。
- **路径查询**：图建好后从 `__destruct` 出发 BFS/DFS 到 `readfile`，打印调用栈即为 POP/魔术方法链，再据此构造序列化对象与触发参数。
- **实现**：作者用 Go + `github.com/VKCOM/php-parser`（支持 PHP8 语法）实现工具（仓库 `LuckyC4t/sctf-fumo-tree-go`）；另说明 CodeQL 不支持 PHP，无法直接复刻该流程。
- 该方法的边界：sanitizer 判断是粗粒度近似（例如把 `base64_encode` 直接当脱敏，而更严谨做法是统计路径上 `base64_encode`/`base64_decode` 次数是否配对），且方法级 call 边不区分调用行，可能引入假路径，需要人工复核。

## 触发条件

- 目标为 PHP 7/8 代码（本例为十几万行随机化类名/方法名的单文件混淆），无法人工通读。
- 已能通过文本搜索确定 source（如 `__destruct`）与 sink（如 `readfile`、`call_user_func` 等危险函数）。
- 代码大量使用魔术方法做间接调用（`__call`/`__invoke`），普通「函数名匹配」的调用图会漏边。
- 具备可运行 php-parser 的环境（Go/PHP 均可），且变量流向以「参数传入 + 方法内赋值」为主、无复杂全局状态。

## 利用步骤

1. **定 source/sink**：文本搜索 `function __destruct`、`readfile`、`call_user_func`、`unserialize` 等关键字，确认唯一的 source 与真实 sink（本例作者先怀疑 `call_user_func`，实际 sink 是 `readfile`）。
2. **解析 AST**：用 php-parser 解析全部代码，遍历 `Class`/`ClassMethod`/`FunctionCall`/`MethodCall` 节点，收集「类-方法定义表」与「调用点表」。
3. **建 call graph**：对每个调用点先按方法名直接匹配定义；未命中时检查所属类是否有 `__call`，若有则解析其 `extract([$name => '硬编码串'])`，以硬编码串作为目标方法名继续匹配；若调用参数是对象且类有 `__invoke`，解析 `__invoke` 中 `base64_decode(...)` 与 `$value[$key]` 的对应关系，确认调用点数组键匹配后连到 `__invoke`。
4. **同步做污点状态**：按「原理」中的四条规则维护每个方法的变量状态 Map，只保留参数可控的调用边；遇到 sanitizer 调用将结果变量置为不可控。
5. **找路径**：从 `__destruct` 对图做 BFS/DFS 到 `readfile`，输出方法级调用栈（本例流程图即“遍历 AST 查找 readfile → 获取 callgraph 中对应目标方法 → 是否存在 → 打印调用栈”）。
6. **复核并利用**：沿路径人工核对每个方法的参数是否真的可控、有无遗漏的过滤分支；然后按该链构造 `unserialize` 的对象属性（POP 链）或对应触发参数，读取目标文件验证。

## PoC

原文给出的是 Go 工具仓库（`LuckyC4t/sctf-fumo-tree-go`），未在正文附可运行代码；以下为按文章逻辑整理的最小算法骨架（伪代码，非直接可运行）：

```text
defs = {}      # (class, method) / function name -> AST node
calls = []     # (caller_method, target_name_or_expr, arg_vars)

walk_ast(file):
    on ClassMethod m: defs[(current_class, m.name)] = m; analyze stmt list
    on MethodCall c: calls.append((current_method, c.name, c.args))
    on FunctionCall f: calls.append((current_method, f.name, f.args))
    on extract([$name => 'lit']): remember lit as dynamic target for current __call

edges = []
for (caller, target, args) in calls:
    if target in defs: edge(caller, target)
    elif caller.class has __call and extract_literal exists: edge(caller, __call); edge(__call, extract_literal)
    elif target is object with __invoke and call_user_func array key == base64_decode(literal):
        edge(caller, __invoke); edge(__invoke, inner_method_with_tainted_arg)

# taint map per method: params=True; $b=$a copies; $b=sanitizer(...) -> False; undefined -> False
# keep edge only if target method's params are tainted at the call site

path = bfs(edges, start='__destruct', goal='readfile')
print(path)   # 方法级调用栈
```

## 变体与关联

- [[code-analysis-vuln-discovery-php-pop-chain-manual-tracing]]：同类 source→sink 的**手工**追踪方法论（`__destruct`→`__toString`/`__call` 接链、反向回溯），适合小规模代码；本卡是混淆大文件下的自动化 AST 调用图实现。
- [[code-analysis-sast-phply-neo4j-php-callchain-sink-query]]：同样是自建 PHP AST 调用图找 source→sink，但那张卡面向常规 PHP 项目（phply 语法降级 + Neo4j 路径查询），只做调用可达性、不含魔术方法动态分发与污点；本卡针对混淆单文件与 `__call`/`__invoke` 间接调用。
- [[code-analysis-sast-rips-php-token-stream-normalization]]、[[code-analysis-sast-rips-source-sink-taint-scan]]：PHP token/污点扫描的通用思路。
- [[ctf-web-php-double-eval-xor-backtick-command]] 等 CTF 卡：具体利用；本卡是定位链路的分析方法。
- 变体：`__call`/`__invoke`/`__get`/`__set`/`__toString` 都可能成为动态分发点；sanitizer 判定可改为 encode/decode 计数配对或符号执行；PHP 8 语法需用支持版本较新的 parser（如 VKCOM/php-parser），老 phply 需先做语法降级。
- 边界：方法级图会丢失「同一调用点参数来源」的细节，可能产生假路径；若变量有复杂跨方法/全局状态，需要更完整的污点分析或动态验证。

## 检测与防御

- 对防御方（审计/蓝队）：混淆与随机化只增加审计成本，不改变攻击面；可用同类 AST 调用图工具排查自家 PHP 代码中的魔术方法链（尤其 `__destruct`/`__wakeup` 到文件/命令 sink 的可达性），并对反序列化入口做类型白名单。
- 对攻击/解题方：先 grep 定 source/sink，再 AST 建图；遇到直接匹配不到的方法名，优先检查 `__call`/`__invoke` 的 `extract`/`call_user_func` 分发规律；把 sanitizer 列表和污点规则显式写进脚本，减少人工误判。
- 加固：PHP 业务避免反序列化不可信数据；魔术方法内不要直接拼接可控路径/命令；`disable_functions` 禁用 `readfile` 等不必要函数；对反序列化输入做类名白名单与长度限制。
