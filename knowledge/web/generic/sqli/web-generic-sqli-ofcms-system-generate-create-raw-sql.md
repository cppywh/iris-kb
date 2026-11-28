---
id: web-generic-sqli-ofcms-system-generate-create-raw-sql
title: OFCMS 后台代码生成 create 直接执行请求 sql：Db.update 执行任意增删改语句，异常消息回显 updatexml 报错注入
type: scenario
domain: web
path: web/generic/sqli
technique: ofcms-system-generate-raw-sql-execution
aliases:
- OFCMS SQL 注入
- SystemGenerateController create
- 代码生成 创建表 任意 SQL
- Db.update(sql) 注入
- updatexml 报错回显
tags:
- java
- ofcms
- cms
- sqli
- error-based
- updatexml
- authenticated
- raw-sql
cve: []
severity: high
confidence: high
affected_versions: OFCMS v1.1.2（原文导入版本，未给出受影响区间）
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V793
  verified_at: '2026-11-15T02:04:48+08:00'
  notes: 已对照原文与本地 61 图核对：代码生成→增加表抓包 POST /ofcms_admin_war/admin/system/generate/create.json（图11）、SystemGenerateController.create 中 getPara("sql")→Db.update(sql)→catch rendFailedJson(..., e.getMessage())（图12-16）、Db.update→conn.prepareStatement(sql)+fillStatement+executeUpdate（图17-18）、select 123 触发 executeUpdate 拒绝（图19）与 updatexml(1,concat(1,user()),1) 回显 XPATH syntax error 'root@localhost'（图20-21）均与原文一致；受影响版本按原文导入源码 ofcms-V1.1.2 保留（图02/05），原文未给受影响区间。
---

## 一句话结论

OFCMS 后台「代码生成 → 创建表」的 `POST /admin/system/generate/create.json` 直接把请求参数 `sql` 交给 `Db.update(sql)` 执行；`Db.update` 内部虽然调用了 `prepareStatement`，但预编译的是整条用户可控 SQL 而不是参数，`executeUpdate()` 允许任意增删改/DDL，并且异常被 `rendFailedJson(..., e.getMessage())` 原样回显，因此可用 `updatexml()` 构造报错注入读取数据库信息。

## 原理

- **入口**：`SystemGenerateController.create()` 仅做 `String sql = getPara("sql"); Db.update(sql);`，没有对语句类型、表名或参数做任何白名单；控制器映射在 `/system/generate`，后台会话可访问 `/admin/system/generate/create.json`。
- **预编译误用**：`Db.update(sql)` 最终走到 `update(Config, Connection, String sql, Object... paras)`，内部 `conn.prepareStatement(sql)` 把整条 SQL 文本作为预编译语句，`fillStatement` 只填充 `paras`（此处为空数组），随后 `executeUpdate()`。由于用户输入已经在 SQL 文本里，预编译并不能防注入——这和“参数化查询”是两回事。
- **语句类型限制**：`executeUpdate()` 只能执行 INSERT/UPDATE/DELETE/DDL 等，执行 SELECT 会抛 `Can not issue executeUpdate() or executeLargeUpdate() for SELECTs`，所以报错注入要使用 UPDATE 等写语句。
- **回显通道**：`create()` 的 catch 块把 `e.getMessage()` 放进 `rendFailedJson`，MySQL 的 `updatexml()`/`extractvalue()` 错误消息（如 `XPATH syntax error: 'root@localhost'`）会直接显示在页面上，形成报错注入。
- **为什么危险**：后台普通管理员即可执行任意 DML/DDL；除读取数据外，还能 INSERT 管理员账号、修改配置表、DROP 表，或结合文件写入/权限提升扩大影响。原文环境为 MySQL，`Db.update` 同样接受 `CREATE TABLE` 等 DDL。

## 触发条件

- 攻击者持有 OFCMS 后台会话（后台账号可登录）。
- 目标版本存在 `SystemGenerateController.create()` 且 `sql` 参数未过滤（原文 v1.1.2）。
- 数据库为 MySQL（`updatexml`/`extractvalue` 可用）或其他支持报错函数的数据库；仅影响回显方式。
- 应用把异常消息返回给客户端。

## 利用步骤

1. 登录后台，访问「代码生成」页面，点击「新增」打开「创建表」对话框。
2. 抓取 `POST /admin/system/generate/create.json` 请求，确认参数名为 `sql`、类型为表单编码。
3. 先提交 `select 123` 观察返回的 `Can not issue executeUpdate() for SELECTs`，确认执行链路与异常回显。
4. 用 UPDATE 语句构造报错注入：`update of_cms_ad set ad_id=updatexml(1,concat(1,user()),1)`，从响应 `XPATH syntax error` 中读取 `user()`。
5. 替换报错函数内的查询（如 `database()`、`version()`、`select group_concat(table_name) from information_schema.tables where table_schema=database()`）逐步取库表数据；注意报错回显长度有限，可分片读取。
6. 需要写操作时可直接 INSERT 管理员记录或修改配置表；仅在授权范围内验证，避免破坏业务数据。

## PoC

```http
POST /admin/system/generate/create.json HTTP/1.1
Host: target:8081
Cookie: JSESSIONID=<admin-session>
Content-Type: application/x-www-form-urlencoded

sql=update of_cms_ad set ad_id=updatexml(1,concat(1,user()),1)
```

```text
响应示例：
java.sql.SQLException: XPATH syntax error: 'root@localhost'
```

```http
# SELECT 被 executeUpdate 拒绝的对照请求
sql=select 123
→ java.sql.SQLException: Can not issue executeUpdate() or executeLargeUpdate() for SELECTs
```

## 变体与关联

- 变体：`extractvalue(1,concat(0x7e,(select ...)))`、几何函数/GTID_SUBSET 等报错函数；报错长度不足时改用时间盲注或写文件。
- 变体：把 UPDATE 换成 INSERT 直接写入管理员账号（密码哈希格式按目标表结构），或用 DDL 修改表结构；`Db.update` 对语句类型不设限。
- 关联：通用“后台 SQL 编辑器/导入功能可执行任意 SQL”模式见同类产品卡；本卡是 OFCMS 的代码生成功能误用预编译的实例。
- 边界：后台账号无该菜单权限、接口被网关限制、异常消息被统一脱敏为“系统错误”、或数据库账号只有只读权限时，利用受限。

## 检测与防御

- 检测：`/admin/system/generate/create.json` 出现 `sql` 参数包含 `updatexml`/`extractvalue`/`information_schema`/`union`/`;` 等特征；响应返回数据库异常原文；后台代码生成功能被非开发人员频繁调用。
- 防御：代码生成/建表功能不应接受原始 SQL；改为结构化表单 + 白名单模板，或仅允许管理员在运维终端执行；数据库账号最小权限，禁止 DDL 与跨库访问。
- 加固：统一异常处理，不向前端返回数据库错误详情；对后台高危接口加二次认证、IP 白名单与操作审计；升级/移除不必要的代码生成模块。
