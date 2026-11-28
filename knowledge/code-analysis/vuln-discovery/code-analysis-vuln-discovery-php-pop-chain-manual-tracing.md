---
id: code-analysis-vuln-discovery-php-pop-chain-manual-tracing
title: PHP POP 链手工追踪方法：从 __destruct 入口经 __toString/__call 接类，再反向回溯危险函数的可控参数链
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: php-pop-chain-manual-tracing
aliases:
- POP 链追踪
- 反序列化链条手工挖掘
- 魔术方法接链
- 从 __destruct 到 call_user_func
- POP gadget 构造方法
tags:
- php
- deserialization
- pop-chain
- magic-method
- source-audit
- methodology
- gadget
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V736
  verified_at: '2026-11-14T06:45:51+08:00'
  notes: 已对照原文与12图核对：方法论各步与原文一致——全局搜 __destruct 定位 Windows（图01/02 的 Conversion trait/Pivot 继承搜索、图03 __call 定位），file_exists 触发 __toString，抽象类不可实例化故用子类 Pivot、trait 随宿主继承，__call hook 因 array_unshift 改写实参而改跳 isAjax（图06），从 filterValue 的 call_user_func（图04）反向回溯 input（图05）→param（图08）→isAjax，config['var_ajax'] 留空跳过按键取值（图09/11 空串），array_walk_recursive 走 if 分支（图10），最后按目标属性名/可见性序列化（图12）。与具体链卡为方法/实例关系；dedup 无 duplicate（12 个 related 均为其他魔术方法组合的具体链），不合并。方法论卡无组件版本，affected_versions 留空正确。未执行 PoC；frontmatter 无 sources/source_url（全库惯例）。
---

## 一句话结论

手工追 PHP POP 链可以按固定流程推进：先定位反序列化入口并选一个能触发后续操作的起点魔术方法（如 `__destruct`），顺着危险调用找到对象被当字符串使用的点（`__toString`），再用继承与 `use`/trait 关系把两段类接起来；在 `__toString` 内寻找调用“不存在的方法”来触发下一跳 `__call`；当 `__call` 改写了实参（如 `array_unshift`）而不能直连危险函数时，用 `hook`/方法映射跳到另一个普通方法，再从危险函数开始反向回溯每一层调用者，直到参数完全可控；最后按目标版本的属性名与可见性构造序列化串，并用断点/`var_dump` 逐跳验证。

## 原理

- **寻找起点**：全局搜索 `function __destruct`（以及 `__wakeup`）找反序列化时自动执行的魔术方法；优先选内部会遍历属性并对元素做文件操作、字符串拼接、`echo` 等“会把对象转字符串”的类，因为这类操作是通往 `__toString` 的天然跳板。
- **寻找第一个跳板**：定位到类似 `file_exists($filename)`、字符串拼接、`echo $obj` 的调用后，全局搜索 `function __toString`，找出能被该调用触发的类；把入口类的属性构造成目标 `__toString` 类对象，第一段链就接通了。
- **接类技巧**：抽象类不能实例化时，找它的具体子类（本例 `Model` 抽象类→`Pivot` 子类）；行为定义在 trait 里时，看哪个类 `use` 了该 trait（`Model use Conversion`），序列化子类对象即可携带 trait 的魔术方法。序列化只需要类名与同名同可见性的属性，属性名/私有性必须与目标版本源码完全一致（private 属性在序列化串中是 `\0类名\0属性名`）。
- **中段跳转**：`__toString` 内部若对某对象调用不存在的方法，即触发该类的 `__call`。在 `__call` 中重点看是否存在 `call_user_func_array($this->hook[$method], $args)` 之类“可调用数组”机制——它天然是把控制流导向任意内部方法的桥梁。
- **参数被改写时的迂回**：如果 `__call` 在调用前 `array_unshift($args, $this)`，危险函数会多收到一个对象参数，无法直接作为 `call_user_func` 回调；此时把 hook 指向另一个方法（本例 `isAjax`），让这个方法的内部流程把参数重新整理成可控形态。
- **反向回溯可控参数**：从危险函数（如 `filterValue` 里的 `call_user_func($filter, $value)`）开始，逐层找调用者（`filterValue ← input ← param ← isAjax`），确认每一层：哪些参数来自攻击者、哪些属性决定分支走向（如 `config['var_ajax']` 必须为空才能跳过按键取值）、危险函数实际收到的 `$value`/`$filter` 是否都能控制。这一步决定了 POC 属性的取值。
- **构造与验证**：用与目标同名同属性可见性的 stub 类组装对象图并序列化；在本地用同版本源码或断点、`var_dump` 确认每一跳的实参与返回值，再提交到目标。

## 触发条件

- 目标存在用户可控的 `unserialize()` 入口（POST/GET 参数、缓存、会话等）。
- 目标类库中存在可组合的魔术方法类（`__destruct`、`__toString`、`__call`、`__get` 等），且能通过属性控制其内部走向。
- 能获得目标框架/应用的源码或版本信息，以核对属性名、可见性与方法实现。

## 利用步骤

1. 梳理入口：搜索 `unserialize(`，确认参数是否用户可控及是否 `allowed_classes` 受限。
2. 找起点：在源码中全局搜索 `__destruct`/`__wakeup`，标记其中会执行文件操作、字符串拼接或对象转字符串的类。
3. 找 `__toString` 并接线：用入口类的数组/属性把目标 `__toString` 类对象带进去；抽象类用具体子类实例化（本例 `Pivot extends Model`），trait 行为随宿主类继承。
4. 追中段：进入 `__toString` 的实现，寻找调用不存在方法的位置以触发 `__call`；分析 `__call` 的 hook/回调机制，决定是把危险函数直接放入 hook，还是跳到另一个方法。
5. 反向回溯：从危险函数出发向调用者逐层回溯，列出每层的参数来源与分支条件，确定对象图中每个属性的取值（例如 `hook` 的键名、`filter` 的函数名、承载命令的数组键）。
6. 构造 POC：写同名 stub 类序列化对象图，`urlencode` 后提交；用 `var_dump`/断点/同版本环境逐跳验证，最后在目标上确认命令回显或副作用。

## PoC

通用检索骨架（以 ThinkPHP 为例，路径按目标项目调整）：

```bash
grep -rn "function __destruct" thinkphp/library/think
grep -rn "function __toString" thinkphp/library/think
grep -rn "call_user_func" thinkphp/library/think
grep -rn "function __call" thinkphp/library/think
```

完整对象图与可执行 payload 见 [[web-php-deserialization-thinkphp51-windows-conversion-request-isajax-filtervalue-rce]]：`Windows.files=[Pivot]`、`append/data` 让 `getAttr` 返回 `Request`、`hook['visible']=[$this,'isAjax']`、`filter='system'`、`config['var_ajax']=''`，GET 参数的值最终进入 `call_user_func('system', $value)`。

## 变体与关联

- 常见起点还有 `__wakeup`、`__destruct` 中的 `echo`/`preg_match`/`htmlspecialchars` 等对象转字符串点，均可作为 `__toString` 的入口跳板。
- 中段除了 `__call`，还可用 `__get`/`__set`/`__isset`/`__invoke` 组合成多跳链；回溯方法与本文一致：从 sink 向调用者逐层找可控参数。
- 与 CodeQL/CPI 等自动化 gadget 链挖掘互补：人工方法适合理解单条链与构造 POC，自动化方法适合在大代码库中枚举候选。
- 关联卡：[[web-php-deserialization-thinkphp51-windows-conversion-request-isajax-filtervalue-rce]]（本篇方法的具体实例）、[[code-analysis-vuln-discovery-codeql-pathproblem-taint-gadget-chain-mining]]（自动化 gadget 链挖掘）。

## 检测与防御

- 在代码审计侧：对 `unserialize` 调用加 `allowed_classes` 白名单，禁止用户输入直达；用静态分析枚举可达的魔术方法组合。
- 在运行侧：升级框架到移除高危 gadget 的版本，禁用不必要的序列化组件；监控请求中的序列化特征与异常命令执行。
- 在开发侧：新代码引入魔术方法时评估其是否可被组合进 gadget 链，避免在魔术方法中做文件/字符串/反射等高危操作。
