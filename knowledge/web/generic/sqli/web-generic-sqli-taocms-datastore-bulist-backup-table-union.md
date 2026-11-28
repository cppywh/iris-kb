---
id: web-generic-sqli-taocms-datastore-bulist-backup-table-union
title: TaoCMS 3.0.2 后台数据库备份 bulist 表名直接拼进 select * from：UNION 注入读任意数据并回显
type: scenario
domain: web
path: web/generic/sqli
technique: taocms-datastore-bulist-table-splice-union-injection
aliases:
- TaoCMS 数据库备份 SQL 注入
- datastore create bulist 注入
- 备份功能表名拼接 SQL 注入
- select * from 表名注入
- TaoCMS 3.0.2 SQLi
tags:
- web
- sqli
- php
- taocms
- backup
- table-name-splice
- union
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: TaoCMS 3.0.2
verification:
  verified_by: verifier-V729
  verified_at: '2026-11-14T05:10:26+08:00'
  notes: 已对照原文与 28 张截图核对：Datastore::create 从 GET 取 bulist 按 | 拆分后直接拼 select * from，截图响应以 REPLACE INTO ... VALUES 附件回显 user() 结果；PoC/Referer 要求与原文一致；已按截图修正输出与落盘描述。未实际复现。
---

## 一句话结论

TaoCMS 3.0.2 后台数据库备份功能 `action=datastore&ctrl=create` 把 `bulist` 参数中的表名直接拼进 `select * from <表名>` 且不做任何过滤，管理员会话下用 `bulist=admin where id=1 union select (user()),2,3,...` 即可 UNION 注入，查询结果随备份内容回显/可下载，读取任意数据库数据。

## 原理

- **功能与代码路径**：后台数据库备份控制器 `Model/Datastore.php` 的 `create()` 读取 GET 参数 `bulist`，按 `|` 拆成多个“表名”，逐个执行 `select * from <表名>` 并把查询结果拼成 `REPLACE INTO ... VALUES(...)` 语句，作为 `backup-<日期>.sql` 附件响应直接输出（页面即下载内容）。
- **注入点**：`bulist` 的值未经任何过滤就被拼进 `"select * from " . $表名`。表名位置不是普通字面量，攻击者可以补 `where` 条件并用 `union select` 追加任意查询；只要列数与原表一致（用数字占位即可），UNION 结果就会进入响应内容；同一 `$bus` 还会被拼进输出的 `REPLACE INTO <表名> (...)` 语句，注入串会同时出现在回显的备份 SQL 里。
- **为什么用 `admin where id=1`**：把原查询限制为单行（`select * from admin where id=1`），方便让 UNION 的列数/行数可控且输出干净；数字占位 `2,3,4,...` 用于对齐列数，`user()` 等函数放在可回显列即可看到结果。
- **权限与 Referer**：该功能位于后台，需要管理员会话（Cookie）；部分版本/路由还会校验 `Referer` 必须为 `admin.php?action=datastore&ctrl=display`，否则请求被拒。攻击者需先获得后台权限（弱口令、会话伪造、CSRF 等）。
- **危害面**：除 UNION 读取管理员/用户表等数据外，还能通过子查询、报错/时间盲注（若 UNION 被过滤）继续注入；备份文件可下载，进一步扩大数据泄露面。

## 触发条件

- 目标为 TaoCMS 3.0.2（或相同 `Datastore::create` 备份实现），攻击者已进入后台或可伪造管理员会话。
- `bulist` 参数用户可控且直接拼进 `select * from`，无表名白名单/转义。
- 数据库为 MySQL（原文环境），UNION 列数可按目标表调整。
- 请求可通过 Referer/CSRF 等校验（带正确的后台 Referer）。
- 无需落盘：查询结果随响应直接回显为 `backup-*.sql` 下载内容。

## 利用步骤

1. 获取后台权限（弱口令/会话等），确认「数据库备份」页面可用，抓包观察 `action=datastore&ctrl=create` 请求与 `bulist` 参数格式。
2. 构造 `bulist=admin where id=1 union select (user()),2,3,4,5,6,7,8`，按目标表实际列数增减数字占位；带后台 Cookie 且 `Referer: http://target/admin/admin.php?action=datastore&ctrl=display`。
3. 观察页面响应或下载生成的 `backup-xxxxx.sql`，在对应列看到 `user()` 结果，确认注入成功。
4. 替换 UNION 查询读取目标数据，例如管理员表账号口令、用户表、配置表；需要更多行/列时调整占位数量。
5. 若 UNION 被过滤，改用报错注入、时间盲注或堆叠（依数据库与驱动支持）继续；拿到数据后清理生成的备份文件。

## PoC

```http
GET /admin/admin.php?action=datastore&ctrl=create&bulist=admin+where+id=1+union+select+(user()),2,3,4,5,6,7,8 HTTP/1.1
Host: target
Cookie: PHPSESSID=<管理员会话>; tao_dig27=<时间戳>
Referer: http://target/admin/admin.php?action=datastore&ctrl=display
```

说明：结构复现的通用 payload，表名/列数/参数名按目标源码调整；不访问、不执行。

## 变体与关联

- 变体：`bulist` 支持多表分隔时，把注入放在任一表名片段；列数不匹配时先 `order by`/报错确定列数。
- 变体：备份结果不可下载时，用 UNION 结果写入页面可见字段，或改走报错/时间盲注。
- 变体：同类「备份/导出功能把表名或字段列表拼进 SQL」的实现都可套用，如报表导出、数据字典、批量删除等。
- 关联：[[web-generic-sqli-xinhu-beifen-huifdatanew-createsql-arbitrary-sql]]（备份恢复功能执行任意 SQL，但入口是 JSON 的 createsql 而非表名拼接）；[[web-java-deserialization-sqlite-jdbc-resource-landing-union-load-extension-rce]]（同样把表名拼进 `select * from`，但为 Java/SQLite 且落到 load_extension RCE）；[[web-generic-sqli-emlog-admin-getusers-like-concat]]（同类 CMS 后台拼接注入）。
- 边界：后台不可达、`bulist` 被表名白名单/正则限制、数据库账号降权或 UNION 被 WAF 拦截时需换注入方式。

## 检测与防御

- **参数化/白名单**：表名无法参数化时使用严格白名单（枚举允许备份的表）；禁止把用户输入作为 SQL 标识符片段拼接。
- **权限**:备份功能仅对必要管理员开放，操作二次确认与审计；备份文件存放在 Web 不可直接访问的目录并加密。
- **检测**：请求参数中出现 `union select`、`where`、逗号数字占位与备份接口组合；短时间内生成大量 `backup-*.sql`；后台访问 Referer 正常但 `bulist` 异常。
- **加固**：升级 TaoCMS 至修复版本；对后台接口加 CSRF Token 与来源校验，不能只依赖 Referer；数据库账号最小权限。
