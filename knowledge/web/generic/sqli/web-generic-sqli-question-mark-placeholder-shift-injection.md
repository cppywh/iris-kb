---
id: web-generic-sqli-question-mark-placeholder-shift-injection
title: SQL 问号占位符顺序替换注入——用户数据里的 ? 抢占后续占位符，使后一参数被拼进 SQL 结构
type: scenario
domain: web
path: web/generic/sqli
technique: question-mark-placeholder-shift-injection
aliases:
- 占位符错位注入
- 问号占位符注入
- formatQuery 注入
- 替换占位符 SQL 注入
- placeholder replacement injection
- JSON.stringify 拼接注入
tags:
- sqli
- nodejs
- placeholder
- prepared-statement
- sqlite
- injection
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V839
  verified_at: '2026-11-16T01:53:44+08:00'
  notes: '已对照原文与图09-13核对：db.run(''insert into posts values (?, ?, ?, ?)'', [noteId,title,content,req.session.login]) 与 #formatQuery 按参数顺序 sql.replace(''?'', JSON.stringify(param.replace(/[\"\\]/g,''''))) 均与原文截图一致；按原文算法用 Node 复算 title=''?''、content=,(select flag from flag),''test[]'') -- - 得到 insert into posts values (1, "",(select flag from flag),''test[]'') -- -"", "test[]", ?)；已把卡内最终 SQL 从单引号版 ",(…)-- -" 修正为 "",(…)-- -""（title 的 \"?\" 两侧引号与 JSON.stringify 引号相邻），并用 Python sqlite3 实测该语句成功把 flag 子查询结果写入 posts.content；Title/Content UI 与列表回显 flag 见 img/12/13。原文未标注组件版本，未设 affected_versions'
---

## 一句话结论

当应用不用数据库驱动真正的预编译语句，而是自己实现 `formatQuery(sql, params)`、循环对整条 SQL 字符串执行 `sql.replace('?', ...)` 时，攻击者在较早的字符串参数里放一个 `?`，会让后一个参数替换到这个「数据里的问号」位置上，从而把本应作为字符串值的内容拼进 SQL 结构，实现注入——简单的引号/反斜杠过滤和 `JSON.stringify` 包裹都挡不住。

## 原理

- 漏洞代码（原文）：
  ```js
  function formatQuery(sql, params = []) {
    for (const param of params) {
      if (typeof param === 'number') {
        sql = sql.replace('?', param);
      } else if (typeof param === 'string') {
        sql = sql.replace('?', JSON.stringify(param.replace(/["\\]/g, '')));
      } else {
        sql = sql.replace('?', ''); // unreachable
      }
    }
    return sql;
  }
  ```
- `String.replace('?', ...)` 只替换**整条字符串中第一个** `?`，而不是「第 n 个占位符」。前一个参数的值如果包含 `?`（例如标题填 `?`），这个 `?` 会被插入到 SQL 文本里，成为下一个参数的替换目标。
- 原文 SQL：`insert into posts values (?, ?, ?, ?)`，参数 `[noteId, title, content, login]`。当 `title = "?"` 时，`content` 的替换落在标题字符串内部的 `?` 上，而不是第三个占位符；`content` 只需不含双引号和反斜杠即可通过过滤，再用逗号、括号和 `-- -` 注释越出字符串/列结构。
- 最终 SQL 形如 `insert into posts values (noteId, "",(select flag from flag),'test[]') -- -"", ?, ?)`（title 的 `"?"` 被内容替换为 `""content""`，两侧引号相邻）：子查询结果作为值插入，`-- -` 注释掉剩余占位符与尾部；由于 `insert ... values` 支持子查询，flag 被写进 posts 表并在列表页回显。
- 根因是「文本替换式占位符」：占位符与数据共享同一个字符串空间，攻击者可以在数据中制造占位符；真正的 prepared statement 在协议层分离 SQL 与参数，不存在这个问题。

## 触发条件

- 应用自行实现占位符替换（`.replace('?', ...)`、字符串格式化、ORM 的 raw SQL 文本替换等），而非使用驱动参数绑定。
- 攻击者控制的较早字符串参数可以包含 `?`，且后面还有同样是字符串、会被拼进 SQL 的参数；
- 数据库/驱动允许在 VALUES 中使用子查询、注释语法（MySQL/SQLite 等常见）；
- 过滤仅删除引号/反斜杠或依赖 `JSON.stringify` 包裹，未阻断逗号、括号、注释等结构字符。

## 利用步骤

1. 识别实现方式：源码审计或行为测试（参数中出现 `?` 时 SQL 结构是否被影响；错误信息中的 SQL 形态）。
2. 在第一个可控字符串参数中填入 `?`，让后续参数的替换目标前移。
3. 在下一个字符串参数中构造越界 payload：用逗号补齐列数、用括号闭合/开始子查询、用 `-- -`（或 `#`）注释掉剩余 SQL；不必使用引号/反斜杠。
4. 提交并观察列表页/数据库回显，如 `content = ,(select flag from flag),'test[]') -- -`，`test[]` 为当前用户名。
5. 根据列数调整 payload，必要时用 UNION/子查询读取任意表。

## PoC

原文 payload（Node.js + SQLite 风格）：

```text
Title:   ?
Content: ,(select flag from flag),'test[]') -- -
```

参数顺序与最终 SQL：

```text
params = [noteId, "?", ",(select flag from flag),'test[]') -- -", login]

-- content 替换了 title 中 "?" 的问号后（title 引号与内容引号相邻）：
insert into posts values (noteId, "",(select flag from flag),'test[]') -- -"", ?, ?)
```

`-- -` 注释掉剩余部分后，插入的值包含 `(select flag from flag)` 子查询结果，列表页显示 flag。

## 变体与关联

- **占位符风格变体**：`?`、`$1`、`:name`、`%s` 等文本替换实现都可能存在同类错位；数值占位符与字符串占位符混用时，攻击者可用字符串中的占位符字符抢占后续替换。
- **注入位置变体**：INSERT/UPDATE 的 VALUES、WHERE 条件、ORDER BY 等；有子查询/注释语法即可扩大利用。
- **关联卡片**：`web-generic-sqli-dotnet-ibatis-dollar-like-soap`、`web-generic-sqli-inxedu-article-delete-mybatis-dollar-in`（`$`/文本拼接型注入）、`web-generic-sqli-hibernate-hql-native-query-injection`（原生 SQL 拼接）、`web-generic-sqli-error-based-extraction`（有回显/报错时的取数方式）。
- **边界**：使用真实 prepared statement/参数绑定即不存在；仅当应用自行做字符串替换且攻击者能让数据参与占位符匹配时才成立；数据库不支持 VALUES 子查询时需换用 UNION/其他语法。

## 检测与防御

- **代码审计**：全局搜索 `.replace('?',`、`formatQuery`、`sprintf`/字符串格式化拼 SQL、ORM 的 raw/`Literal` 文本替换；确认是否使用驱动 `prepare/execute` 绑定参数。
- **修复**：改为数据库驱动的参数化查询（SQLite 用 `db.run(sql, params)` 原生绑定，MySQL 用 `?` 占位绑定等）；不要自己实现占位符替换；若必须动态拼接，只允许白名单的标识符，值一律走参数绑定。
- **检测**：SQL 日志中出现非预期结构（注释符、逗号/括号改变列数）、参数值含 `?` 且随后 SQL 结构变化；WAF 对数据中的 `?` 无法可靠拦截，应在代码层修复；对报错信息做脱敏，避免泄露 SQL 形态。
