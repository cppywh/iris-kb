---
id: web-generic-sqli-mybatis-plus-wrapper-pagination-sink-inventory
title: MyBatis-Plus 条件构造器与分页插件 SQL 注入 sink 清单：apply/last/exists/having/orderBy/groupBy/inSql 与 PageHelper 排序
type: scenario
domain: web
path: web/generic/sqli
technique: mybatis-plus-wrapper-pagination-sqli-sinks
aliases:
- MyBatis-Plus Wrapper 注入
- QueryWrapper SQL注入
- apply 注入
- last 注入
- orderBy 注入
- inSql 注入
- PageHelper 排序注入
- MyBatis-Plus 分页插件注入
tags:
- sqli
- java
- mybatis-plus
- wrapper
- pagination
- pagehelper
- code-audit
- sink-inventory
- order-by
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:36:30+08:00'
  notes: 已对照原文全文核对（原文内嵌图片为 storage.tttang.com 远程链接，本地无图，按正文为准）：apply/last/exists/notExists/having/orderBy/orderByAsc/orderByDesc/groupBy/inSql/notInSql、${ew.customSqlSegment}/${ew.SqlSegment} 自定义 SQL、PaginationInnerInterceptor 的 Page.addOrder 与 PageHelper setOrderBy/startPage 第三参数均与原文第三、四节一致；JDBC/MyBatis/Hibernate 部分按既有卡去重未成卡。PoC 表述由“真实审计示例”改为原文演示代码。原文无受影响版本区间，保持 clear。dedup 候选均为具体 CVE/实战实例（updatewrapper-column-sqli、fastcms、pagevo 等），本卡为 API sink 清单，非同一链。
---

## 一句话结论

MyBatis-Plus 的 `QueryWrapper`/`UpdateWrapper` 只对条件**值**做 `#{}` 预编译，条件**列名**、排序字段、`apply`/`last`/`exists`/`having`/`inSql` 里的原生 SQL 片段，以及分页插件的排序参数仍是字符串拼接；审计时只要请求参数能到达这些形参且没有白名单，就等价于 SQL 注入。

## 原理

- **Wrapper 的 SQL 生成语义**：`wrapper.eq("author", author)` 生成 `author = ?`（值走预编译），但第一个参数 `author` 是列名，JDBC 无法用占位符绑定标识符，只能原样拼进 SQL 文本。`like`/`in` 等条件方法同理：列名拼接、值预编译。
- **显式接受 SQL 片段的 API**（危险面最大）：
  - `apply(String applySql, Object... params)`：把 `applySql` 直接拼进 WHERE；只有 `applySql` 中的 `{0}`、`{1}` 等占位与 `params` 对应时才预编译，直接字符串拼接则注入；
  - `last(String lastSql)`：无视优化规则拼到 SQL 末尾（常见 `order by ...`、`limit ...`），用户可控即注入；
  - `exists/notExists(String sql)`：拼成 `EXISTS (sql)`；
  - `having(String sqlHaving, Object... params)`：与 `apply` 相同的 `{index}` 预编译规则，直接拼接则注入；
  - `inSql/notInSql(R column, String inValue)`：拼成 `column IN (inValue)`，`column` 与 `inValue` 任一可控都可注入；
  - `orderBy/orderByAsc/orderByDesc(R... columns)`、`groupBy(R... columns)`：列名不可预编译，用户可控即注入。
- **Wrapper 自定义 SQL（`${ew.customSqlSegment}` / `${ew.SqlSegment}`）**：Mapper 中用 `${ew...}` 接收 Wrapper 生成的片段。MyBatis-Plus 对其中的 `like`/`in`/`eq` 等已做预编译，但 `last`、`orderBy` 等本来就拼接的方法仍会把原始文本带进 `${}`，风险随 Wrapper 的方法而转移，而不是安全。
- **分页插件同样有排序拼接**：
  - `Page.addOrder(OrderItem.asc(order))`：排序字段直接拼进 `ORDER BY`；
  - PageHelper 的 `Page.setOrderBy(String)`、`PageMethod.startPage(int,int,String orderBy)`、`PageHelper.startPage(int,int,String orderBy)` 都把第三个参数当排序 SQL 拼接。
- **为什么值位置安全而标识符位置不安全**：预编译只覆盖「参数值」，SQL 语法结构（列名、表名、排序方向、整个子句）必须在执行前确定，因此框架只能拼接。框架提供了 `LambdaQueryWrapper`（列名由方法引用生成）来消除用户字符串进入列名的可能，但 `last`/`apply` 等原生 SQL 接口仍无法用 Lambda 保护。

## 触发条件

- 应用使用 MyBatis-Plus 的字符串列名 Wrapper（`QueryWrapper`/`UpdateWrapper`），或使用 Wrapper 自定义 SQL `${ew.customSqlSegment}`。
- 请求参数被传入上述危险方法的列名/原生 SQL 参数：通用查询组件、动态排序、动态表名/字段过滤、后台导出查询等。
- 未对列名/排序字段做枚举白名单，或 `apply`/`having` 未使用 `{index}` 参数占位。
- 分页接口把用户排序字段传给 `Page.addOrder`/PageHelper `startPage`/`setOrderBy`。
- 目标数据库与注入类型匹配（报错、布尔或时间盲注可自选）。

## 利用步骤

1. 审计入口：全局搜索 `.apply(`、`.last(`、`.exists(`、`.notExists(`、`.having(`、`.inSql(`、`.notInSql(`、`.orderBy`、`.orderByAsc(`、`.orderByDesc(`、`.groupBy(`，以及 `addOrder(`、`setOrderBy(`、`startPage(` 的第三个参数。
2. 回溯参数来源：是否来自 Controller 的 `@RequestParam`/`@RequestBody`/路径变量；中间是否有白名单、枚举映射或字段存在性校验。
3. 判断 Wrapper 自定义 SQL 的暴露面：Mapper 中 `${ew.customSqlSegment}`、`${ew.SqlSegment}` 是否被业务 Controller 直接透传排序列。
4. 构造验证 payload：
   - 排序/列名位置：`(case when (select sleep(3))>0 then 1 else 2 end)`、`updatexml(...)`、`if(1=1,sleep(3),0)`；
   - `apply`/`having` 值位置：若接口把参数放到 `{0}` 则安全，直接拼接则按普通 SQL 注入测试；
   - `last`：拼接 `order by (select 1 from (select sleep(3))x)` 等。
5. 观察响应时间、错误页或日志中的最终 SQL，确认注入类型后按对应数据库语法取数。

## PoC

文章中的典型危险写法（均为原文演示代码，未在本机复跑）：

```java
// apply 直接拼接：title 可控即注入；安全写法为 .apply("title={0}", title)
wrapper.eq("author", author).apply("title=" + title);

// last：order by 列名直接拼接
wrapper.last("order by " + column);

// exists：子查询文本直接拼接
wrapper.exists("select title from tutorials where title = " + title);

// having：聚合过滤条件直接拼接
wrapper.select().groupBy("author").having("id > " + id);

// orderBy / orderByAsc / orderByDesc：排序列名直接拼接
wrapper.select().orderBy(true, true, column);
wrapper.select().orderByAsc(column);

// groupBy：分组列名直接拼接
wrapper.select().groupBy(column);

// inSql：列名与子查询都可控
wrapper.select().inSql(column, "select id from tutorials where id >" + id);

// 分页插件：排序字段拼接
personPage.addOrder(OrderItem.asc(order));
```

Wrapper 自定义 SQL 的暴露方式：

```java
// Mapper：${ew.customSqlSegment} 接收 Wrapper 生成片段
@Select("select * from persons ${ew.customSqlSegment}")
List<Person> selectPerson(@Param(Constants.WRAPPER) Wrapper wrapper);

// Controller：排序列由用户传入，orderByAsc 拼接后进入 ${}
wrapper.orderByAsc(column);
```

安全对照：

```java
// 值走预编译；{0} 占位让参数作为值绑定
wrapper.eq("author", author).apply("title={0}", title);
// 排序列使用枚举白名单或 Lambda 映射
wrapper.orderByAsc("create_time"); // 固定值
```

## 变体与关联

- 关联：[[web-java-framework-mybatis-plus-updatewrapper-column-sqli]]（CVE-2024-35548）是 Wrapper 列名注入的具体 CVE 实例（`eq` 第一参数）；本卡是同类风险 API 的审计清单，覆盖 `apply/last/exists/having/orderBy/groupBy/inSql` 与分页插件。
- 关联：[[web-generic-sqli-mybatis-dollar-brace-injection]] 覆盖 Mapper 中 `${}` 的值/表名/ORDER BY/IN/LIKE 五类落点；本卡补充 Wrapper API 层与 `${ew.customSqlSegment}` 的传递路径。
- 关联：[[web-generic-sqli-fastcms-article-list-orderby-injection]] 是 `orderByDesc` 进入 `${ew.customSqlSegment}` 的真实案例；[[web-generic-sqli-pagevo-sort-orderby-pagesql-injection]] 覆盖分页实体 `sort` 进入 `${pageSql}` 的变体。
- 关联：[[code-analysis-source-audit-jdbc-hql-concat-regex]] 提供大型项目 JDBC/HQL 拼接审计的正则筛选方法，可作为本卡 API 搜索的补充。
- 边界：`LambdaQueryWrapper`/`LambdaUpdateWrapper` 的列名来自方法引用，不接收用户字符串，但 `last`/`apply` 等原生 SQL 方法仍需单独审查；`apply`/`having` 使用 `{index}` 参数时安全；MyBatis-Plus 不同版本 API 可能增删，但「标识符/原生 SQL 拼接」这一语义长期不变。

## 检测与防御

- 修复：列名/排序字段使用枚举白名单映射（请求值 → 固定列名），禁止直接透传；`apply`/`having` 一律使用 `{index}` 参数；`last`/`exists`/`inSql` 尽量禁用用户输入，必须使用时做严格正则白名单。
- 修复：优先使用 `LambdaQueryWrapper`；分页排序也走同样的列名白名单；Wrapper 自定义 SQL 的 `${ew...}` 入口不得把外部排序字段直接放进 Wrapper。
- 检测（SAST/代码审计）：对 Wrapper 危险方法调用做 sink 规则，追踪第一个参数（列名/原生 SQL）的数据流；对 `Page.addOrder`、`PageHelper.startPage` 第三个参数做同样规则。
- 检测（运行时）：MyBatis SQL 日志中 ORDER BY/WHERE 出现 `sleep(`、`updatexml`、`extractvalue`、`case when`、注释符等异常表达式；接口响应时间突增或数据库报错信息外泄。
- 防御：统一查询组件对字段名做 `Set.contains` 白名单；生产关闭详细 SQL 错误回显；对高频排序参数做长度/字符集限制。
