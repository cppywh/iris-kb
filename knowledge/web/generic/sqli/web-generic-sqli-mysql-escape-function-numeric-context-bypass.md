---
id: web-generic-sqli-mysql-escape-function-numeric-context-bypass
title: 数字型上下文绕过 mysql_real_escape_string：id=1 or 1=1
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-real-escape-string-numeric-context-bypass
aliases:
- 数字型注入
- mysql_real_escape_string 无效
- id=1 or 1=1
- DVWA Medium SQL Injection
- 转义函数上下文绕过
- 不加引号的数字参数注入
tags:
- sqli
- numeric-injection
- escape-bypass
- mysql
- php
- dvwa
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V784
  verified_at: '2026-11-14T20:55:48+08:00'
  notes: '原文无本地图片（10 张为 CSDN 外链），按正文核对：Medium 用 mysql_real_escape_string 转义 \x00,\n,\r,\,'',",\x1a 且前端下拉框，抓包 id=1'' or 1=1 # 报错、id=1 or 1=1 # 查询成功；PHP 语句 user_id = $id 为无引号数字上下文，转义函数形同虚设，PoC 与原文一致。Low/High 按同链 merge 判断成立（union 七步法卡与子句矩阵卡均存在）。原文未显式标注受影响版本，未设 affected_versions。'
---

## 一句话结论

当 `id` 这类参数在 SQL 中处于不带引号的数字上下文（如 `WHERE user_id = $id`）时，`mysql_real_escape_string` 只转义 `\x00,\n,\r,\,',",\x1a` 等字符，对数字上下文完全无效；把请求参数改成 `1 or 1=1 #` 即可让 `WHERE` 恒真并注释掉尾部，返回全量数据/绕过原限制。DVWA Medium 用下拉框限制输入只是前端约束，抓包改包即可复现。

## 原理

- **转义函数只作用于字符串字面量边界**：`mysql_real_escape_string` 的职责是让 `'`、`"`、`\` 等字符不能终止字符串；它不改变数字/表达式上下文中的 SQL 语法。若参数在语句里是 `user_id = $id`（无引号），输入本身就被当成 SQL 表达式的一部分，没有任何边界需要「转义」。
- **数字型与字符型的判定**：先试 `id=1' or 1=1 #` —— 多出来的单引号制造语法错误（回显报错），说明引号会进入 SQL；再试 `id=1 or 1=1 #` —— 不依赖引号，若查询成功（返回所有记录），说明该参数是数字型，且转义函数拦不住。
- **`#` 的作用**：MySQL 中 `#` 到行尾为注释，可截断原语句的剩余部分（如 `LIMIT 1` 或其它条件）；HTTP 中需 URL 编码为 `%23`（也可用 `-- `）。
- **前端约束无效**：Medium 页面用 `<select>` 下发固定 id 值，只是浏览器侧限制；安全边界必须在服务端。

## 触发条件

- 后端把数字参数直接拼接进 SQL（无预处理/强类型转换）。
- 唯一防护是 `mysql_real_escape_string` 之类的字符串转义，或只在前端做限制。
- 参数值可被客户端篡改（抓包改包）。
- 仅限授权测试。

## 利用步骤

1. 正常提交 `id=1` 观察回显，抓包准备改包。
2. 试字符型：`id=1' or 1=1 #`（`%23`），出现 SQL 报错 → 引号进入语句。
3. 试数字型：`id=1 or 1=1 #`，若成功返回所有用户记录，确认数字型注入且转义函数无效。
4. 在此基础上套用联合注入流程取数据（`order by` 定列、`union select` 找显示位、`information_schema` 拖库），参见 [[web-generic-sqli-union-seven-step-extraction]]。
5. 若原语句尾部有 `LIMIT 1` 等限制，`#` 注释后即可返回多行（High 级别的 `1' or 1=1 union select ... #` 同理）。

## PoC

```http
POST /vulnerabilities/sqli/ HTTP/1.1
Host: dvwa
Cookie: PHPSESSID=...; security=medium
Content-Type: application/x-www-form-urlencoded

id=1 or 1=1 %23&Submit=Submit
```

```text
原语句：SELECT first_name, last_name FROM users WHERE user_id = $id;
注入后：SELECT first_name, last_name FROM users WHERE user_id = 1 or 1=1 #;
结果：返回 users 表全部记录（绕过 id 限制）
```

原文实测：`id=1' or 1=1 #` 报错、`id=1 or 1=1 #` 查询成功，证明是数字型注入且 `mysql_real_escape_string` 形同虚设。

## 变体与关联

- 联合注入完整拖库流程见 [[web-generic-sqli-union-seven-step-extraction]]；LIMIT 等子句位置的处理见 [[web-generic-sqli-mysql-clause-position-injection-matrix]]。
- 同类「转义函数被绕过」：[[web-generic-sqli-gbk-wide-byte-escape-bypass]]（宽字节绕过字符集转义）、[[web-generic-sqli-login-password-unquoted-or-bypass]]（未加引号的密码字段用 or 优先级万能密码）。
- 变体：`and 1=1` / `or sleep(5)` / `union select ...` 均可直接拼接；若参数被强转 int 或走预编译则不成立。
- 边界：数字型上下文只说明无需引号闭合，具体可利用性仍取决于回显/权限；原文未给出后端源码。

## 检测与防御

- **修复**：全部使用参数化查询/预编译绑定；数字参数强制 `intval`/类型转换并校验取值范围；不要用 `mysql_real_escape_string` 作为唯一防线。
- **检测**：监控数字参数中出现空格、`or`、`#`/`%23`、`union`、`sleep` 等 SQL 关键字与语法错误；同一参数高频报错。
- **加固**：数据库账号最小权限、关闭详细报错、WAF 覆盖数字上下文的注入特征；前端下拉框不能替代服务端白名单。
