---
id: web-java-expression-scxml-assign-expression-rce-script-bypass
title: Apache Commons SCXML assign expr 表达式求值 RCE：script 标签被过滤时改用 assign 执行任意 Java 调用
type: scenario
domain: web
path: web/java/expression
technique: scxml-assign-expression-evaluation-rce-script-blacklist-bypass
aliases:
- SCXML assign RCE
- Commons SCXML 表达式注入
- script 过滤绕过 assign
- SCXMLReader RCE
tags:
- java
- scxml
- expression-injection
- jexl
- rce
- blacklist-bypass
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V740
  verified_at: '2026-11-14T07:53:42+08:00'
  notes: 已对照原文与截图核对：/object 路由 check 仅用 getElementsByTagName(script) 过滤、assign expr 替代绕过、SCXMLReader.read+executor.go 触发链与原文代码一致；PoC XML 与图03 jar_cache 内容逐字一致；图04 为本地 127.0.0.1:8080 路径穿越指向 jar_cache 后返回成功文本并弹计算器（本地 RCE 已打通）。与 web-java-deserialization-tostring-scxml-remote-url-jexl-script-rce（反序列化 toString 入口、script 元素）为不同入口/绕过点，dedup 边界成立。未验证点：未复跑；原文『打远程』一节仅展示平台已结束与表情包（图05/06），远程环境未实际打通，卡内未声称远程成功。
---

## 一句话结论

应用用 Apache Commons SCXML 解析并执行用户可控的 SCXML 文件、且只按字面过滤了 `<script>` 标签时，攻击者改用 `<assign location="s" expr="...">` 即可让 SCXML 表达式求值器执行任意 Java 调用（如 `''.getClass().forName('java.lang.Runtime').getRuntime().exec(...)`），在 `SCXMLExecutor.go()` 进入对应状态时触发命令执行。

## 原理

- **SCXML 的可执行内容**：SCXML 状态机在 `<state>` 的 `<onentry>`/`<onexit>`/`<transition>` 中支持可执行元素（executable content），包括 `<assign>`、`<script>`、`<log>`、`<if>`、`<send>`、`<foreach>` 等。执行器在进入状态时逐个执行这些元素。
- **assign 的语义**：`<assign location="变量" expr="表达式"/>` 要求求值 `expr` 并把结果写入数据模型；表达式由配置的 `Evaluator`（如 JEXL）解释。JEXL 支持属性链与方法调用，`''.getClass()` 可拿到 `Class`，再 `forName("java.lang.Runtime")` 与 `getRuntime().exec(...)` 完成任意命令执行。
- **为什么黑名单会失效**：应用只检查 `doc.getElementsByTagName("script")` 是否为空，拦的是元素名 `script`；`assign` 是另一个合法的可执行元素，同样会求值表达式，不在黑名单内。这是“按语法元素名做黑名单”而不是“禁止表达式求值能力”的典型绕过。
- **触发链**：`SCXMLReader.read(file)` 解析攻击者控制的 XML → `executor.setStateMachine(scxml)` → `executor.go()` 进入 `initial` 指定的状态 → 执行 `<onentry><assign .../></onentry>` → Evaluator 求值表达式 → 命令执行。
- **成立前提**：SCXML 内容或路径可控（文件上传、路径穿越读临时文件、远程 URL 等均可），且执行器使用支持反射/方法调用的表达式语言（JEXL 等）。

## 触发条件

- 应用解析并执行用户可控的 SCXML（`SCXMLReader.read` + `SCXMLExecutor.go`），且未禁用可执行内容。
- 过滤只针对 `<script>` 等单一元素名，未限制 `<assign>`/`<log>` 等同样求值表达式的元素。
- classpath 存在 commons-scxml2 及对应表达式求值器（JEXL 等）。
- 攻击者能把 SCXML 文件放到目标可读路径（上传、jar 协议缓存、路径穿越指向临时文件等）。

## 利用步骤

1. 确认 `/object?object=` 之类端点把参数拼进文件路径并由 SCXMLReader 解析、执行。
2. 构造 SCXML，用 `<assign>` 代替 `<script>` 承载表达式执行载荷。
3. 将 SCXML 文件送入目标可读路径（本案用 XXE `jar:http` 落临时文件，见 [[web-generic-xxe-java-jar-protocol-remote-file-cache-staging]]）。
4. 通过路径穿越把 object 参数指向该文件，触发 `SCXMLExecutor.go()` 执行命令。

## PoC

```xml
<?xml version="1.0"?>
<scxml xmlns="http://www.w3.org/2005/07/scxml" version="1.0" initial="run">
  <state id="run">
    <onentry>
      <assign location="s"
              expr="''.getClass().forName('java.lang.Runtime').getRuntime().exec('open -a calculator')"/>
    </onentry>
  </state>
</scxml>
```

```text
GET /object?object=../../../../tmp/jar_cache<随机>.tmp
# 响应 "X ME , X ME , XX ME ~~" 的同时弹出计算器
```

## 变体与关联

- 同一组件的另一条触发路径：反序列化 `toString()` → `SimpleSCXMLInvoker.invoke` 远程加载 SCXML，再用 `<script>` + JexlEvaluator 执行代码，见 [[web-java-deserialization-tostring-scxml-remote-url-jexl-script-rce]]；本卡是「script 被过滤 → assign 绕过」的文件解析入口场景。
- 其他可执行元素：若 assign 也被过滤，可尝试 `<log expr>`、`<if cond>`、`<foreach array>` 等会求值表达式的元素；也可用 `datamodel` 表达式。
- 载荷投递：本案用 XXE jar 协议把 SCXML 落到临时目录；其他投递方式包括上传、日志写入、路径穿越包含。

## 检测与防御

- 检测：服务端解析 SCXML 的请求参数中出现 `assign`/`script`/`expr` 等关键字；XML 中 `location`、`expr` 属性含 `getClass`、`forName`、`Runtime`、`ProcessBuilder` 等反射/命令链；SCXML 文件来自临时目录或非常规路径。
- 修复：不要解析不可信的 SCXML；禁用或移除可执行内容（使用自定义 Evaluator 白名单，或只允许数据模型赋值而禁止方法调用）；对 SCXML 做 XML Schema 校验并限制元素/属性；升级 commons-scxml2 并关注相关 RCE 修复。
- 加固：文件解析端点限制路径根目录（禁止 `../`）；SCXML 源文件存放在不可由用户写入的目录；对表达式求值启用沙箱。
