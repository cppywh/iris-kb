---
id: web-php-bt-panel-phpmyadmin-unauth-direct-login
title: 宝塔面板 phpMyAdmin 未授权直接登录数据库（Linux 7.4.2 / Windows 6.8）
type: scenario
domain: web
path: web/php
technique: bt-panel-phpmyadmin-unauth-direct-login
aliases:
- 宝塔 phpmyadmin 未授权访问
- 宝塔面板 /pma
- 888 端口 phpMyAdmin
- 宝塔数据库未授权登录
tags:
- php
- baota
- phpmyadmin
- unauthorized
- database
- panel
cve: []
affected_versions: 宝塔 Linux 面板 7.4.2 / 宝塔 Windows 面板 6.8（原文显式）
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V713
  verified_at: '2026-11-14T00:26:35+08:00'
  notes: 已对照原文 12028 核对：原文显式写'宝塔Linux面板7.4.2版本和Windows面板6.8版本存在phpmyadmin未授权访问漏洞'，KB affected_versions='宝塔 Linux 面板 7.4.2 / 宝塔 Windows 面板 6.8（原文显式）'与之相符；检测路径 /pma 或 /phpmyadmin、URL http://ip:888/pma、需已安装 phpMyAdmin 均与原文一致。未验证点：原文仅一句话描述，无复现步骤/截图与数据库登录回显，卡内 INTO OUTFILE getshell 属延伸推断，PoC 未复跑。
---

## 一句话结论

宝塔 Linux 面板 7.4.2 与 Windows 面板 6.8 存在 phpMyAdmin 未授权访问问题：安装了 phpMyAdmin 的面板会在 888 端口的 `/pma`（或 `/phpmyadmin`）暴露一个未鉴权的 phpMyAdmin 入口，攻击者无需面板/数据库口令即可直接登录数据库管理界面，进而查看、导出、修改数据库数据。

## 原理

- 宝塔面板默认在 888 端口提供管理服务，并为方便管理内置 phpMyAdmin（通常位于 `/pma`，部分部署为 `/phpmyadmin`）。
- 受影响版本（Linux 7.4.2、Windows 6.8）中该 phpMyAdmin 入口未做鉴权：访问特定 URL 即可进入已登录/可免密登录的 phpMyAdmin 会话，绕过面板账号与数据库密码校验。
- phpMyAdmin 的权限继承其配置中的数据库账号（常为 root 或高权限账号），因此未授权访问等价于获得数据库读写能力；若 MySQL 允许 `FILE` 权限，还可读写服务器文件。
- 危害为敏感数据泄露与数据篡改；结合 `INTO OUTFILE` 写 Web 目录可进一步 getshell（取决于 MySQL 权限与目录可写性）。

## 触发条件

- 宝塔 Linux 面板 7.4.2 或 Windows 面板 6.8（原文显式标注版本）。
- 面板 888 端口可达，且已安装 phpMyAdmin（宝塔面板通常在安装数据库时提供）。
- 未额外对 `/pma` 做 IP 白名单/反向代理认证。

## 利用步骤

1. 目录扫描发现 `/pma` 或 `/phpmyadmin`（例如对 `http://target:888/` 扫描）。
2. 直接访问 `http://target:888/pma`，若进入 phpMyAdmin 界面且无需输入账号密码，即存在未授权。
3. 在 phpMyAdmin 中浏览数据库、导出数据、执行 SQL（如 `SELECT ... FROM mysql.user`）。
4. 若数据库账号具备 `FILE` 权限且 Web 目录可写，可 `SELECT '<?php ... ?>' INTO OUTFILE '/www/wwwroot/.../shell.php'` 写 webshell。
5. 也可修改管理员密码/插入数据实施进一步控制。

## PoC

```text
1) 目录扫描：/pma 或 /phpmyadmin
2) 访问：http://target:888/pma
3) 无需账号密码进入 phpMyAdmin；执行：
   SHOW DATABASES;
   SELECT user,host,authentication_string FROM mysql.user;
```

## 变体与关联

- 其他面板类未授权：宝塔 phpMyAdmin 888 端口、Harbor 未授权添加管理员、Jenkins 未授权 Script Console（本仓库相关面板/组件卡）。
- 数据库暴露类：MySQL 3306 弱口令/未授权、Redis 未授权（参见 `pentest-initial-access` 系列）。
- 若 `/pma` 需要登录，可结合宝塔默认口令/信息泄露或 MySQL root 弱口令。

## 检测与防御

- 升级宝塔面板至修复版本；面板与 phpMyAdmin 不直接暴露公网。
- 对 `/pma`、888 端口设置 IP 白名单/反向代理认证；修改默认 phpMyAdmin 路径并禁用免密登录。
- 监控 phpMyAdmin 访问日志与异常 SQL（`INTO OUTFILE`、`mysql.user` 查询）；数据库账号最小权限，禁用 FILE。
