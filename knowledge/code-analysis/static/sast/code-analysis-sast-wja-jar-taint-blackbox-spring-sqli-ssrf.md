---
id: code-analysis-sast-wja-jar-taint-blackbox-spring-sqli-ssrf
title: wJa 对闭源 Spring jar 的白盒污点跟踪加黑盒验证：反编译调用链到 JdbcTemplate.query，注解拼 URL 后布尔盲测确认
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: wja-jar-taint-spring-sqli-ssrf-blackbox
aliases:
- wJa 白盒黑盒
- cheetah 污点脚本
- TrackVarIntoFun
- 闭源 jar 审计
- Spring 注解拼测试链接
- JdbcTemplate.query sink
- or 1=1 长度盲测
tags:
- java
- spring
- sast
- taint-analysis
- jar
- cheetah
- sqli
- ssrf
- code-audit
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:03:04+08:00'
  notes: 已对照原文与10图核对：图1流程图、图2 Spring Boot 2.5.3/8080、图4 IndexController 注解入口、图5 IndexDb 拼接 like 后 JdbcTemplate.query、图6白盒输出（Integer/String.valueOf 链标红）、图7黑盒命中 one/optionalLike 两链接、图8-10 SSRF 链（URL/openConnection/BufferedReader.<init> 与 baidu 关键字）。TrackVarIntoFun/GetAllMethodName/注解 API 描述与脚本一致；wJa 0.99 test 为工具版本，未设 affected_versions 正确。dedup 候选为 Tai-e/CodeQL 等其他工具或 Spring 技巧，非同链；dup-scan 无本卡 pair。未执行文中脚本。
---

## 一句话结论

wJa 能把闭源 Spring Boot jar 反编译成 AST 并按调用链做污点跟踪：用 `TrackVarIntoFun` 从 Controller 入口参数追到 `JdbcTemplate.query`（SQLi sink）或 `BufferedReader.<init>`（SSRF 链），用脚本按 `Integer.valueOf`/`String.valueOf` 等 sanitizer 剪枝，再用 Spring 注解拼出真实 URL，最后以 `or 1=1`/`or 2=1` 响应长度差异或外连百度关键字做黑盒确认，得到「白盒 + 黑盒都命中」的高置信候选链。

## 原理

- **处理链**：解析 jar → 解析 class 结构 → 反编译得到 AST → 优化 AST → 生成 Java 代码 → 编写调用链跟踪脚本 → 过滤函数剪枝 → 黑盒 Fuzzer。Spring Boot 的类位于 `BOOT-INF/classes`，Controller 层是对外接口入口，作为污点 source。
- **污点三元组实例化（SQLi）**：source 为 Spring 接口入口参数；sink 为 `org/springframework/jdbc/core/JdbcTemplate.query` 的第 0 个参数（SQL 语句）；sanitizer 为 `Integer.valueOf`、`String.valueOf` 等类型转换。
- **调用链跟踪 API**：`TrackVarIntoFun(起始类, 起始方法, 起始参数下标, 目标类, 目标方法, 目标参数下标)` 返回执行流 node 数组；node 含所在 class 与 AST，`GetJavaSentence` 可还原该 node 的 Java 代码。`GetAllMethodName` 列出类的方法，需跳过 `<init>`（构造方法）与 `<clinit>`（静态代码块）。跟踪到目标方法即停止；未到目标也会返回全部执行流，因此要自己判断最后一个 node 是否包含 `.query(`。
- **剪枝判断**：对每个 node 的代码用正则 `String.valueOf(.*?)`、`Integer.valueOf(.*?)` 匹配，命中即视为经过 sanitizer 的链并打红；全部 node 都没有 sanitizer 且末节点到达 sink 的链，才进入下一步。
- **注解拼 URL**：`GetClassAnnotation`、`GetClassMethodAnnotation`、`GetClassMethodArgAnnotation` 取类/方法/参数注解，`GetAnnotationArgListValue`、`GetAnnotationArgSingValue` 取注解中的 `value`；解析 `@RequestMapping`、`@PostMapping` 的路径与 `@RequestParam` 的参数名，拼成 `http://host:port/<classPath>/<methodPath>?<param>=<值>`。
- **黑盒 SQLi 判断**：先请求原 URL 与 `' or 1=1--+`，若响应长度变化，再请求 `' or 2=1--+`，若长度回到原值则判定存在注入。用 `or` 而不是 `and`，是因为不知道参数默认值，`and` 可能让原查询本就无结果而无法比较。
- **黑盒 SSRF 判断**：让接口参数请求 `http://www.baidu.com`，若响应中出现 `//www.baidu.com/` 关键字即认为服务端确实发起了外部请求。
- **Java 特性处理**：wJa 会自动解析接口/实现类（如 `SQLIDao` → `SQLIDaoImpl`）并跟踪变量转换（sink 用的是拼接后的 `sql` 变量而非入参 `name`），这是纯字符串污点工具容易断链的地方；`GetAllClassName` 可批量遍历含路由注解的类，适配大型项目。

## 触发条件

- 目标是闭源 Java Web 项目，能拿到可运行的 jar（Spring Boot fat jar 或业务 jar + 依赖）。
- 本地有 Java 运行环境与 wJa（原文用 0.99 test 版本），并了解 cheetah 脚本基本语法。
- 已有可运行的靶场/实例用于黑盒验证，能访问对应 HTTP 端口。
- 接受静态候选仍需人工复核，工具输出是「可能存在漏洞的调用链」而非最终结论。

## 利用步骤

1. `java -jar shootingRange.jar` 启动目标，确认 Spring 版本与端口。
2. `java -jar wJa.jar` 打开 jar，在 Decompile 视图从 `BOOT-INF/classes` 的 controller 包确认入口类。
3. 在 cheetahLanguage 视图编写脚本：`GetAllMethodName` 遍历入口类方法（跳过 `<init>`），对每个方法调用 `TrackVarIntoFun(className, methodName, 0, "org/springframework/jdbc/core/JdbcTemplate", "query", 0)`。
4. 遍历返回 node：`GetJavaSentence` 取代码，命中 `String.valueOf`/`Integer.valueOf` 的链标记为已过滤；末节点包含 `.query(` 且无 sanitizer 的链输出为可疑调用链。
5. 解析入口类与方法的 Spring 注解，拼出测试 URL；调用 `judgeSQLI` 做 `or 1=1` / `or 2=1` 长度对比，命中则输出「测试存在 SQL 注入漏洞」。
6. 将 sink 换成 `java/io/BufferedReader` 的 `<init>` 第 0 个参数、黑盒换成百度关键字判断，即可复用同一脚本查 SSRF；用 `GetAllClassName` 扩展到全项目类。

## PoC

```text
# cheetah 脚本核心（原文脚本改写为要点）
function track(className, methodName, url){
    allNode = TrackVarIntoFun(className, methodName, 0,
              "org/springframework/jdbc/core/JdbcTemplate", "query", 0);
    size = GetArrayNum(allNode);
    if(StrFindStr(GetJavaSentence(allNode[size-1]), ".query(", 0) != "-1"){
        # 遍历 node，用 String.valueOf(.*?) / Integer.valueOf(.*?) 判断 sanitizer
        # 无 sanitizer 时：解析 @RequestMapping/@PostMapping/@RequestParam 拼 URL
        api = url . getSpringAnnotationValue(an) . "?" . argName . "=Wker";
        if(judgeSQLI(api) == 1){ printcolor("测试存在SQL注入漏洞!", 3); }
    }
}
function judgeSQLI(api){
    res  = HttpGet(api, "");
    res1 = HttpGet(api . "%27%20or%201=1--+", "");
    if(GetStrLength(res1[0]) != GetStrLength(res[0])){
        res2 = HttpGet(api . "%27%20or%202=1--+", "");
        if(GetStrLength(res2[0]) == GetStrLength(res[0])){ return 1; }
    }
    return 0;
}
```

```text
# 输出示例（原文）
[+]IndexController  this.indexLogic.getStudent(username)
[+]IndexDb          new StringBuilder().append("select * from students where username like '%").append(username)
[+]IndexDb          this.jdbcTemplate.query(sql, IndexDb.ROW_MAPPER)
白盒测试发现此调用链可能存在漏洞，生成测试链接进行黑盒测试
[+]生成测试链接: http://127.0.0.1:8080/sqlInjection/one?username=Wker   测试存在SQL注入漏洞!
```

SSRF 版把 sink 改为 `java/io/BufferedReader` 的 `<init>`，黑盒判断为 `HttpGet(api . "http://www.baidu.com", "")` 后检查响应是否包含 `//www.baidu.com/`。

## 变体与关联

- sink 可替换：JDBC 之外还可追 MyBatis `${}` 拼接、命令执行、文件读写等；source 也可从 `@RequestBody` 对象字段或 `HttpServletRequest.getParameter` 返回值建模。
- 大型项目用 `GetAllClassName` 批量遍历类，只对类注解能拼出路径的 Controller 跑跟踪，避免手工输入类名。
- 与现有 Java 污点工具卡对比：[[code-analysis-sast-taie-java-taint-audit-toolchain]]（Tai-e 的 classpath 分离与 only-app 断链补全）、[[code-analysis-sast-tabby-neo4j-controller-sink-callchain]]（Tabby 用 Neo4j 存调用图）、[[code-analysis-sast-codeql-custom-taint-steps]]（CodeQL 补污点传播）；wJa 的特点是内置反编译 + AST + 脚本化调用链跟踪 + 注解生成黑盒 URL 的一体化流程。
- 黑盒布尔盲测本身是通用 SQLi 验证手法（布尔盲注的 `or 1=1` / `or 1=2` 长度对照）；本卡把它与白盒调用链串成闭环。

## 检测与防御

- 本卡是审计/测试方法，不是对目标的攻击链，防御侧对应：使用参数化查询（PreparedStatement）替代字符串拼接 SQL；SSRF 侧对 URL 参数做协议/域名白名单与内网地址过滤。
- 从防御检测角度：如果自身项目被此类工具扫描并触发黑盒请求，日志中会出现带 `or 1=1--+`/`or 2=1--+` 的请求与响应长度差异，可作为攻击测试特征；对外部 URL 参数出现 `http://www.baidu.com` 之类的探测也可告警。
- 审计侧建议：工具报出的候选链必须人工确认参数可达性与 sanitizer 语义（`Integer.valueOf` 并不总能完全阻断注入），再进入黑盒验证。
