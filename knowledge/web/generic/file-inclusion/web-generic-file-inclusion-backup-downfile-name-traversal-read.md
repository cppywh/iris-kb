---
id: web-generic-file-inclusion-backup-downfile-name-traversal-read
title: 后台数据库备份下载 downfile 的 name 参数直接拼接：../ 穿越下载任意文件源码
type: scenario
domain: web
path: web/generic/file-inclusion
technique: backup-downfile-name-traversal-read
aliases:
- downfile name 穿越
- 备份下载任意文件
- name=../index.php
- 数据库备份下载路径穿越
- Content-Disposition 源码下载
tags:
- php
- path-traversal
- arbitrary-file-download
- arbitrary-file-read
- backup
- cms
- backend
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:22:11+08:00'
  notes: '已对照原文与图08-10核对：downfile(string $name) 仅 iconv 与反斜杠替换后拼 $this->config[''path''].$name，file_exists 失败时 $this->error($file_path) 泄露完整路径；图10 实测 name=../index.php 返回 200、Content-Disposition: attachment，响应体为勾股CMS入口源码（Copyright 2021 勾股），与卡片 PoC 一致。dedup 除自身外均 related/new。原文未标注受影响版本，未设置 affected_versions。'
---

## 一句话结论

后台「数据还原 → 备份下载」的 `downfile?name=` 接口把文件名参数直接拼到备份目录后 `fopen`/`fread` 输出，只做 `iconv` 编码转换与反斜杠替换，未过滤 `../`；把 `name` 改成 `../index.php` 即可在响应中下载到站点入口文件的源码（响应头为 attachment），进一步可下载数据库配置、其它备份与任意可读文件。

## 原理

- **直接拼接**：`downfile(string $name)` 中 `$file_name = $name`，随后 `$file_path = $this->config['path'] . $file_name`，仅执行 `str_replace('\\','/')` 统一斜杠。`$this->config['path']` 是备份文件目录，`../` 原样保留，拼接结果在 `fopen` 时由文件系统解析并上跳。
- **读取与输出**：`file_exists($file_path)` 后 `fopen($file_path, "r")`，循环 `fread` 并 `echo`，同时设置 `Content-type: application/octet-stream`、`Content-Disposition: attachment; filename = <name>` 等下载头；因此响应体就是目标文件的原始内容，浏览器/工具直接保存为附件。
- **为什么成立**：备份下载功能需要读写备份目录，代码默认「管理员可信」且只关注文件名编码（UTF-8 转 GB2312），没有 `basename()`、`realpath()`、白名单或 `..` 过滤；文件名参数因此等价于任意相对路径读取原语。
- **附带信息泄露**：文件不存在时 `$this->error($file_path)` 会把拼接后的完整服务器路径返回给前端，可用来探测目录结构与定位 Web 根。
- **危害**：可读取入口源码、数据库配置文件（数据库账号口令）、`.env`、其它备份 SQL（可能含用户数据）、日志等；读取源码后还可为后续注入/反序列化等攻击提供线索。

## 触发条件

- 已取得后台管理员会话（数据备份/还原功能通常位于系统管理菜单）。
- 备份下载接口的文件名参数直接参与路径拼接，未做规范化或目录约束。
- Web 进程对目标文件有读权限；目标文件存在。

## 利用步骤

1. 登录后台进入「系统管理 → 数据备份/数据还原」，抓取备份列表中的下载请求，确认参数名（本例为 `name`）与正常文件名（如 `20220203-113614-1.sql`）。
2. 把 `name` 改为 `../index.php` 发送请求，确认响应为站点入口源码且带 attachment 头。
3. 按目录层级调整 `../` 数量，读取 `../config/database.php`、`../.env`、`../vendor/...` 等配置与源码；也可读取同目录其它 SQL 备份获取用户数据。
4. 利用读到的数据库凭据、密钥或源码中的漏洞点继续扩大控制。
5. 若目标文件不存在，观察报错中泄露的绝对路径，校准目录层级。

## PoC

```http
GET /admin/database/downfile?name=../index.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>
```

响应特征：

```http
HTTP/1.1 200 OK
Content-Disposition: attachment; filename = ../index.php
Content-Type: text/html; charset=UTF-8

<?php ... // 站点入口源码
```

## 变体与关联

- 后台备份/下载类穿越的其它形态：[[web-generic-file-inclusion-backup-param-download-delete-traversal]]（backup/file 双参数拼接，同一接口还带递归删除）、[[web-generic-file-inclusion-bosscms-backup-download-id-traversal-readfile]]（id 参数 readfile）、[[web-generic-file-inclusion-seacms-admin-safe-arbitrary-file-download]]（安全目录下载接口）。
- 若 `../` 被过滤，可尝试 URL 编码、双写 `....//`、`..%2f`、反斜杠等变体，需结合中间件解码顺序测试。

## 检测与防御

- **路径约束**：用 `realpath()` 解析下载路径并校验必须位于备份目录内，或只允许下载数据库映射表中登记过的备份 ID/文件名；拒绝 `..`、绝对路径与分隔符。
- **文件类型**：只允许备份扩展名（如 `.sql`、`.zip`）并强制 `basename()`。
- **错误处理**：不要在前端回显完整服务器路径。
- **检测**：下载请求参数含 `../`、编码后的点或路径分隔符时告警；监控后台下载非备份目录文件的行为。
