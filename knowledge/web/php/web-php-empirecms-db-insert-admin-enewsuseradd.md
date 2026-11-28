---
id: web-php-empirecms-db-insert-admin-enewsuseradd
title: 帝国CMS 数据库直写创建后台管理员：enewsuser 与 enewsuseradd 双表缺一不可
type: scenario
domain: web
path: web/php
technique: cms-db-admin-account-insert
aliases:
- 帝国CMS 添加后台管理员
- enewsuser enewsuseradd 双表
- 帝国CMS 数据库加账号
- EmpireCMS 数据库创建管理员
- 帝国CMS 登录失败安全问答
tags:
- empirecms
- php
- cms
- mysql
- admin-account
- post-exploitation
- database
- enewsuser
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V823
  verified_at: '2026-11-15T17:35:35+08:00'
  notes: 已对照原文全文与图 20-24、26 核对：adminfun.php 先查 enewsuser（checked=0，DoEmpireCMSAdminPassword 比对 password/salt/salt2）、再查 enewsuseradd（!user_addr[userid] 即失败）与原文源码片段一致；仅插主表登录失败、补 enewsuseradd 同 userid 行后 admin4 成功登录后台的过程与截图一致；后续备份看 phpinfo、导入系统模型上传 a.php.mod 亦相符。未验证点：adminclass=1/groupid=1 为超级管理员的字段语义按截图（admin4 属超级管理员）与同类实现补齐，原文未逐字段解释；目标与本地均为帝国CMS 7.2（目标环境版本，非受影响区间，未 set affected_versions）；frontmatter 无 sources/source_url。
---

## 一句话结论

拿到帝国CMS 数据库写权限后，仅向 `{前缀}enewsuser` 插入管理员行并不能登录后台：登录逻辑随后还会用该 `userid` 查 `{前缀}enewsuseradd`（安全问答表），查不到即按登录失败处理；两张表同时插入（或复制同版本后台创建账号的行）后，即可用已知明文口令登录后台。

## 原理

- EmpireCMS 后台登录在 `e/admin/adminfun.php` 中分两段校验：
  1. 认证码：若 `$ecms_config['esafe']['loginauth']` 有配置，提交的 `loginauth` 必须与之相等；
  2. 账号口令：`SELECT userid,password,salt,salt2,... FROM {前缀}enewsuser WHERE username='...' AND checked=0`，再用 `DoEmpireCMSAdminPassword(明文, salt, salt2)` 计算并与 `password` 字段比较。
- 通过用户名/口令后还有“安全问答”分支：`SELECT userid,equestion,eanswer,openip,certkey FROM {前缀}enewsuseradd WHERE userid=<该用户 userid>`；代码在 `!$user_addr['userid']` 时直接按登录失败处理。后台正常创建的账号必定在 enewsuseradd 中有一行（`equestion=0` 表示未设置问答），这是应用层维持的不变量。
- 因此只 INSERT enewsuser、或只把某行口令哈希改成已知值，会得到“用户名、密码或安全答案有误”的通用报错——原因不是口令不对，而是第二张表缺少对应行。
- 口令哈希算法封装在 `DoEmpireCMSAdminPassword()` 中，随版本可能不同，无需逆推：在同版本帝国CMS 本地环境用后台正常创建一个已知口令的账号，把 enewsuser 行的口令相关字段（password、rnd/md、salt、salt2 等）原样作为模板，换 userid/username 插入目标库；再按同一 userid 插入 enewsuseradd 行（`equestion=0`、`eanswer` 为空），即可用本地创建时的明文口令登录。
- `checked=0` 是登录查询条件的一部分（0 为正常可用状态），插入时必须带上；`adminclass=1`、`groupid=1` 对应超级管理员，`userid` 选目标库中未使用的值。

## 触发条件

- 能连接目标 EmpireCMS 的 MySQL，且对 `enewsuser`、`enewsuseradd` 有 INSERT/UPDATE 权限（例如从 `e/config/config.php` 拿到库口令、SQL 注入具备写权限、数据库弱口令直连等）。
- 已知表前缀（默认 `phome_`，以 `dbtbpre` 为准）与后台路径（默认 `/e/admin`，常被改名）。
- 已知目标版本，并有同版本本地环境可正常登录后台创建模板账号；或能读到该版本 `DoEmpireCMSAdminPassword` 源码。

## 利用步骤

1. 读取 `e/config/config.php`，获得数据库主机、库名、账号、口令与表前缀，连接数据库确认 `enewsuser`、`enewsuseradd` 两表存在。
2. 本地部署同版本帝国CMS，在后台创建一个已知口令的管理员；用 SQL 客户端查看其 enewsuser 行，记录 password、rnd/md、salt、salt2、adminclass、groupid、checked、styleid 等列的值。
3. 在目标库选一个未使用的 userid，向 enewsuser 插入新行：用户名改为自己的，口令相关列原样复制本地模板，`checked=0`，`adminclass=1`，`groupid=1`，其余列按本地模板或默认值补齐。
4. 以同一 userid 向 enewsuseradd 插入一行：`equestion=0`，`eanswer`、`openip`、`certkey` 置空，`certtime=0`。
5. 访问后台登录页，用本地创建模板账号时的明文口令登录；若仍报错，逐项核对 `checked` 是否为 0、enewsuseradd 是否有对应 userid、认证码 `loginauth` 是否随表单提交。
6. 登录后利用后台功能继续 getshell（备份、导入系统模型、模板编辑等）。

## PoC

```sql
-- 表前缀以 config.php 的 dbtbpre 为准；口令相关列复制同版本本地后台创建的管理员行
INSERT INTO phome_enewsuser
(userid, username, password, rnd, adminclass, groupid, checked, styleid, filelevel,
 salt, salt2, loginnum, lasttime, lastip, truename, email)
VALUES
(<新 userid>, 'auditadmin', '<本地模板 password>', '<本地模板 rnd>', 1, 1, 0, 1, 1,
 '<本地模板 salt>', '<本地模板 salt2>', 0, 0, '', 'audit', '');

-- 缺少这一行时后台登录必定失败
INSERT INTO phome_enewsuseradd
(userid, equestion, eanswer, openip, certkey, certtime)
VALUES
(<同一 userid>, 0, '', '', '', 0);
```

说明：不同小版本的表结构列数与默认值可能有差异，稳妥做法是把本地模板行整行复制后只改 `userid`、`username`；上述语句给出最小必填列。验证时使用一次性测试账号并及时清理。

## 变体与关联

- 变体：不新增账号，直接 `UPDATE` 现有管理员的 password、salt、salt2 为本地模板值（明文即本地口令），同样不必破解原哈希；缺点是覆盖原账号、易被察觉。
- 变体：若能取得目标版本源码，可直接按 `DoEmpireCMSAdminPassword` 实现生成哈希，免去本地装站；该函数在不同版本可能变化，需按源码核对。
- 变体：同一思路适用于任何“登录状态跨多张表”的 CMS——先读登录源码确认必须满足的不变量，再一次性补齐所有必需行，避免只改主表导致“口令明明正确却登录失败”。
- 关联：[[web-generic-file-upload-empirecms-model-import-mod-php-rce]]（进入后台后的导入模型 getshell）、[[web-php-rce-empirebak-backup-tablename-config-injection]]（同 CMS 的备份功能注入）、[[web-php-joomla-db-root-reset-admin-password-hash]]（另一种 CMS 的数据库改管理员）。

## 检测与防御

- 检测：数据库审计出现对 `enewsuser`/`enewsuseradd` 的非应用来源 INSERT/UPDATE；两表在同一时间窗出现新 userid；新管理员账号首次登录的来源 IP、时间与库变更时间接近。
- 防御：应用数据库账号遵循最小权限（正常业务不需要写管理员表时就不授予）；`e/config/config.php` 限制 Web 进程读取权限、避免备份/旁站泄露；数据库不对外网开放并使用强口令。
- 加固：后台启用并定期更换认证码 `loginauth`；限制 `/e/admin` 访问来源（IP 白名单/VPN）；开启后台登录日志与异地登录告警。
- 响应：删除异常管理员账号与 enewsuseradd 行、轮换全部管理员口令、审计后台操作记录与写入的 webshell。
