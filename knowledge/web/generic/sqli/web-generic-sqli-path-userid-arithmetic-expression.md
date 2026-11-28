---
id: web-generic-sqli-path-userid-arithmetic-expression
title: 路径参数 userId 数字型 SQL 注入：1001-1 算术表达式仍返回 1000 号记录
type: scenario
domain: web
path: web/generic/sqli
technique: numeric-path-param-arithmetic-sqli
aliases:
- 数字型注入
- 1001-1 注入
- 路径参数 SQL 注入
- userId 注入
- 算术表达式验证注入
- examCard 注入
tags:
- sqli
- numeric-injection
- path-parameter
- arithmetic-expression
- mysql
- black-box
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V723
  verified_at: '2026-11-14T03:26:38+08:00'
  notes: 已对照原文与截图核对：examCard/userId/1001-1 响应与 1000 为同一考生准考证(周某)，算术求值成立，注入点确凿；原文仅做到表达式验证、未展示 UNION/时间盲注取数，卡内已如实注明
---

## 一句话结论

招聘平台打印页的 `/Home/Job/examCard/userId/1001-1` 与 `/Home/Job/examCard/userId/1000` 返回同一份准考证，说明 userId 路径参数被原样拼进 SQL，数据库把 `1001-1` 当算术表达式求值为 1000——数字型 SQL 注入成立，可继续用布尔/时间盲注或 UNION 读取库内数据。

## 原理

- **数字型注入不需要引号闭合**：后端把路径段 userId 直接字符串拼接进类似 `WHERE id = <userId>` 的语句（没有引号包裹、没有预编译），攻击者加任意 SQL 运算符都会进入表达式上下文。
- **算术表达式是数字型注入的标准存在性证明**：业务流程没有理由把 `1001-1` 当作合法用户 ID；如果页面返回的确实是 1000 号用户的数据，就证明该字符串被数据库当作表达式计算，而不是被当作字符串比较或被参数校验丢弃。
- **与同一接口的越权测试共用入口**：作者先在水平越权测试中确认 `userId/1000` 正常回显，再在同一个参数上把 `1000` 换成 `1001-1`，响应内容与 1000 完全一致（同一考生的准考证），因此注入点确凿。
- **为什么危害不止于「回显同一行」**：能控制表达式就能构造布尔条件、时间函数与 UNION，后续可拖库；本文只做到表达式验证，未展示数据提取，但注入原语已完整成立。

## 触发条件

- 存在形如 `/xxx/userId/<数字>` 的路径参数注入点，参数被拼接进 SQL 且未被强类型转换或参数化。
- 参数校验缺失或只在前端/路由层做数字校验（可用 `-`、`+`、`*`、`/` 绕过的场景）。
- 查询结果会渲染回页面（本例为准考证 HTML），便于观察回显差异。

## 利用步骤

1. 在越权测试中得到正常请求 `GET /Home/Job/examCard/userId/1000`，记录响应内容作为基准。
2. 请求 `GET /Home/Job/examCard/userId/1001-1`；若返回与 1000 相同的记录，确认数字型注入。
3. 进一步验证：`userId/1001-2` 应返回 999 号记录（可预测偏移）；`userId/1000 AND 1=1` 与 `userId/1000 AND 1=2` 做布尔对照；`userId/1000 AND SLEEP(5)` 观察响应延迟。
4. 确认列数后用 `UNION SELECT` 回显库名/表名；或用 sqlmap `-u "http://target/Home/Job/examCard/userId/1000*"` 自动化。
5. 提取管理员账号、证件数据等，按需扩大影响。

## PoC

```http
GET /Home/Job/examCard/userId/1001-1 HTTP/1.1
Host: target
Cookie: PHPSESSID=<任意有效会话>
```

响应与 `/Home/Job/examCard/userId/1000` 一致（同一考生的准考证），即 `1001-1` 被数据库求值为 1000。原文另以 `1001-1` 与 1000 两次响应截图对照佐证。

## 变体与关联

- 若空格/运算符被 WAF 拦截，可变形为 `1001/**/-/**/1`、`1001%2b-1` 等；若参数只允许数字，可尝试 `1000` 后接编码的运算符。
- 与同文章中的「打印页 userId 越权」卡的关系：同一参数既缺归属校验又缺参数化，越权用于逐个读、注入用于整表拖库，常在同一入口并存，测试时应同时覆盖。
- 与库内其他数字型注入卡的区别：本卡是路径段参数、以算术表达式作为最小验证，适用于 RESTful 风格 `/xxx/{id}` 路由的快速判断。

## 检测与防御

- 所有 SQL 一律使用参数化查询/预编译，禁止把路由参数拼接进语句。
- 对 userId 等 ID 参数做服务端强类型转换（如整型 cast）并在非法输入时直接 400，表达式字符不进入数据库。
- WAF 与日志对路径段中的算术运算符、布尔关键字、时间函数特征做检测；监控同一会话对同一打印接口的高频异常 payload。
- 数据库账号最小权限，避免注入后可直接文件读写或命令执行。
