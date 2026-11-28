---
id: code-analysis-source-audit-java-preparedstatement-misuse-in-like-orderby
title: Java 预编译防注入的边界：先拼接再 prepareStatement、IN 列表、LIKE 与 ORDER BY 四处仍会注入
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: java-preparedstatement-misuse-audit-boundaries
aliases:
- PreparedStatement 不等于安全
- 预编译失效场景
- IN 子句注入
- LIKE 拼接注入
- ORDER BY 注入
- MyBatis
- Hibernate HQL 注入
tags:
- java
- jdbc
- mybatis
- hibernate
- sqli
- code-audit
- preparedstatement
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:23:49+08:00'
  notes: '已对照原文与61张本地图（压缩后逐张）核对：图3 Statement 拼接注入 admin'' and 1=1#；图4 ? 占位后 JDBC4PreparedStatement 显示单引号被转义；图5 先拼接再 prepareStatement 仍注入；图6 IN 1,2) or 1=1# 返回全表；图7/8 B站 delIds 以 :2, 分割生成 ?；图9-13 LIKE 正常/注入(a%'' or 1=1#)/安全写法；图14-21 setString 内 isEscapeNeededForString/needsQuoted/StringBuilder 加引号转义调试；图22-27 MyBatis #{} 注入失败与 ${} 注入成功；图28-48 XMLScriptBuilder isDynamic→DynamicSqlSource(GenericTokenParser ${})/RawSqlSource(GenericTokenParser #{})、#{} 替换为 ?；图49-61 ParameterHandler.setParameters→setString 回到 JDBC。卡内四处失效边界、MyBatis/Hibernate 对比与原文一致；原文另有8处 aliyuncs 外链图无法读取（不影响本地图覆盖的结论）。原文未标注组件版本，未设 affected_versions。dedup 候选为各细分技术卡（MyBatis ${}、ORDER BY 标识符等）非同一条链，本卡为审计边界综述并已互链；dup-scan 无本卡 pair。未执行文中注入/调试。'
---

## 一句话结论

`prepareStatement` 与 MyBatis `#{}` 只在「SQL 结构固定、用户数据走绑定参数」时才能防注入：先把请求参数拼进 SQL 文本再 `prepareStatement`、MyBatis 使用 `${}`、以及 `IN` 列表 / `LIKE` 模式串 / `ORDER BY` 列名等无法直接占位的位置用拼接，仍然是完整的 SQL 注入；驱动对绑定参数只做转义（MySQL Connector/J 的 `setString` 会加引号并转义），不会改写 SQL 文本本身。

## 原理

- **预编译为什么有效**：`PreparedStatement` 先用 `?` 把语句结构（词法/语法/语义）编译好，执行阶段只把参数当数据填入，注入串无法改变已确定的执行逻辑；`Statement` 每次执行都重新编译整条文本，拼接进去的 `' or 1=1#` 会成为 SQL 结构的一部分。
- **先拼接再预编译 = 无效**：`String sql = "select * from users where username = '" + req.getParameter("username") + "'"; connection.prepareStatement(sql);` 中 `prepareStatement` 编译的已经是攻击者构造好的文本，等价于 Statement；MyBatis 的 `${}` 同理，它在 `TextSqlNode`/`DynamicSqlSource` 阶段直接把参数替换进 SQL 文本。
- **绑定参数只保护参数位**：MySQL Connector/J 的 `ClientPreparedStatement.setString` 会先 `isEscapeNeededForString` 扫描 `'`、`\`、`\0`、换行等字符，需要时用 StringBuilder 重新构造「加引号 + 转义」的字符串再交给服务端；安全的前提是这段数据只作为 `?` 的值，而不是拼进 SQL 关键字/结构位置。
- **IN 列表**：`delete from users where id in(" + delIds + ")"` 中 `delIds=1,2) or 1=1#` 会闭合 `in(...)` 并追加永真条件；正确做法是按分隔符拆分元素、按元素个数生成同样数量的 `?`，再逐个 `setInt/setString`。
- **LIKE 模式串**：`where username like '%" + con + "%'` 可被 `%' or 1=1#` 注入；正确做法是 `like ?` 并在 `setString` 时传 `"%"+con+"%"`，而不是把通配符拼进 SQL 文本；MyBatis 可用数据库自带的 `concat('%',#{name},'%')`（MySQL）/ `||`（Oracle）/ `+`（SQL Server）。
- **ORDER BY / 表名 / 列名**：字段名不能用 `?` 占位（占位符会带引号变成字符串字面量），所以开发者常用拼接或 `${}`；这些位置必须用固定枚举/白名单映射，不能直接接收用户输入。
- **MyBatis 解析差异**：`XMLScriptBuilder.parseDynamicNode` 判断是否含 `${}`，含则用 `DynamicSqlSource` 走 `GenericTokenParser("${","}")` 文本替换；不含则 `RawSqlSource` 用 `GenericTokenParser("#{","}")` 把占位符替换为 `?`，最终 `ParameterHandler.setParameters → setString` 回到 JDBC 预编译。因此 `#{}` 的值安全、`${}` 不安全，但 `#{}` 也救不了 ORDER BY 这类结构位置。
- **Hibernate**：`createQuery("from People where username='" + username + "'")` 与 `createNativeQuery(... + ...)` 都是拼接注入；正确方式是位置参数 `?1`、命名参数 `:name`、命名参数列表或 JavaBean `setProperties`，底层同样最终走 JDBC `setString`。

## 触发条件

- 目标 Java 项目使用 JDBC、MyBatis 或 Hibernate 执行 SQL，且存在以下任一形态：SQL 文本由请求参数拼接后再 `prepareStatement`；MyBatis mapper 使用 `${}` 接收用户输入；`IN`/`LIKE`/`ORDER BY` 等位置直接拼接用户输入。
- 参数可从 HTTP 请求到达（`getParameter`、`@RequestParam`、Mapper 方法参数）。
- 数据库错误/结果回显或时间差异可被观测（盲注条件）。

## 利用步骤

1. 在代码中搜索 `prepareStatement(`、`createQuery(`、`createNativeQuery(`、`${`、`in(`、`like`、`order by` 等关键字，判断 SQL 文本是否含用户输入拼接。
2. 对确认拼接的入口，先用单引号/注释测试闭合：JDBC/MyBatis 例 `admin' and 1=1#`，LIKE 例 `%' or 1=1#`，IN 例 `1,2) or 1=1#`。
3. 观察结果差异（返回所有行、登录成功、错误、时间延迟）确认注入；对 `#{}`/`?` 的参数位尝试注入应失败，可作为安全对照。
4. ORDER BY 位置先判断是否拼接字段名，尝试 `order by 1`、`order by (select ...)`、报错/时间盲注；确认可控后按数据库类型取数。
5. 结合 `information_schema`/报错/时间盲注读取表与数据；MyBatis `${}` 位置可直接注入联合查询。

## PoC

```java
// 仍可注入：先拼接再 prepareStatement
String sql = "SELECT * FROM users WHERE username = '" + req.getParameter("username")
           + "' AND password = '" + req.getParameter("password") + "'";
PreparedStatement pstt = connection.prepareStatement(sql);
pstt.executeQuery();

// 仍可注入：IN 列表拼接
String sql2 = "delete from users where id in(" + delIds + ")";   // delIds = 1,2) or 1=1#
```

```sql
-- 通用 payload
username: admin' and 1=1#
-- LIKE 拼接
con: %' or 1=1#
-- IN 列表拼接
delIds: 1,2) or 1=1#
```

```xml
<!-- MyBatis：${} 文本替换可注入；#{} 走 ? 绑定 -->
<select id="vuln">select * from users where username = "${username}"</select>
<select id="safe">select * from users where username = #{username}</select>
```

## 变体与关联

- 大型 JDBC/HQL 项目的正则批量审计方法见 [[code-analysis-source-audit-jdbc-hql-concat-regex]]；本卡聚焦「预编译/参数绑定使用正确仍失效」的四种结构位置与调试原理。
- JDBC Statement 登录拼接的实战案例：[[web-generic-sqli-java-jdbc-statement-login-concat-multi-dao]]；Hibernate HQL/原生 SQL 注入：[[web-generic-sqli-hibernate-hql-native-query-injection]]、[[web-generic-sqli-hibernate-hql-backslash-escape-union]]。
- MyBatis `${}` 与 LIKE/IN 位置：[[web-generic-sqli-docsys-getuserlist-mybatis-like]]、[[web-generic-sqli-hanvon-eface-order-columnkey-mybatis]]、[[web-generic-sqli-inxedu-article-delete-mybatis-dollar-in]]；MyBatis sink 的 SAST 抽取：[[code-analysis-sast-mybatis-mapper-sql-concat-sink-extraction]]。
- 标识符位置的通用注入：[[web-generic-sqli-java-identifier-table-order-by-injection]]；预编译在特殊编码下的绕过（宽字节等）见 [[web-java-component-mysql-connector-j-cve-2024-37704-setblob-gbk-wide-byte-sqli]]。

## 检测与防御

- **代码审计**：看到 `prepareStatement` 不要直接判安全，先确认 SQL 字符串是否由拼接构造；看到 `#{}` 确认是否是结构位置（ORDER BY/表名）或 `${}`；看到 `IN`/`LIKE` 确认是否动态生成占位符。
- **修复**：值位置统一 `?`/`#{}` 绑定；`IN` 按元素数量生成占位符并逐个绑定；`LIKE` 在参数值里加 `%`；ORDER BY/表名/列名用固定白名单映射；禁止 `${}` 接收外部输入。
- **检测**：请求参数出现 `'`、`#`、`--`、`) or`、`%'`、`order by` 等特征；SQL 日志中出现拼接后的异常语句；WAF 对 `in(`、`like`、`order by` 上下文做语义检测。
- **加固**：数据库账号最小权限、关闭详细报错、开启慢查询/审计；对 MyBatis 全局扫描 `${}` 使用点并纳入 CI 检查。
