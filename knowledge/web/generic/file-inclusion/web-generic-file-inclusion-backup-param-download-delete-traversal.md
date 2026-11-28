---
id: web-generic-file-inclusion-backup-param-download-delete-traversal
title: 后台备份管理 backup 参数未过滤：跨目录 readfile 任意文件下载 + delDir 递归删除任意目录
type: scenario
domain: web
path: web/generic/file-inclusion
technique: backup-param-download-delete-path-traversal
aliases:
- backup 参数路径穿越
- 备份下载跨目录
- del_backup 任意目录删除
- MT_DATA_PATH 拼接穿越
- 后台备份 getshell 前奏
tags:
- php
- path-traversal
- backup
- arbitrary-file-read
- arbitrary-directory-delete
- admin
- cms
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V838
  verified_at: '2026-11-16T01:47:22+08:00'
  notes: '已对照原文（xz.aliyun.com/news/10436）与18张图逐张核对：图13/16 后台『工具→数据备份/数据恢复』菜单；图14 download() 源码 backup_name/file 仅 trim， = MT_DATA_PATH . backup_path . backup_name . ''/'' . file，file_exists 后 readfile；图15 实测 GET ...a=download&backup=..&file=s.txt 返回 Content-Disposition: attachment; filename="s.txt" 且内容为 test，跨目录下载成功；图17 del_backup() 源码 ->delDir(MT_DATA_PATH . backup_path . [''backup''].''/'')；图18 实测 GET ...a=del_backup&backup=../s 返回 {"status":1,"msg":"操作成功"}，跨目录删除成功。卡片 PoC/参数/响应与原文字节级一致；环境 Windows + PHP 5.5.38 与截图一致。dedup 仅自匹配，候选（bosscms 下载穿越、jfinalcms/goldlib 删除穿越、lmxcms 删除等）均 related/new，本卡合并下载+删除两原语，非同链；dup-scan 无涉及 pair。原文未给 CMS 版本，未设 affected_versions。未验证点：未复现。卡片未修改。'
---

## 一句话结论

文库系统后台备份管理把 `backup`（备份名）与 `file`（文件名）直接拼进 `MT_DATA_PATH . backup_path` 后使用：下载接口用 `readfile()` 输出，删除接口交给 `Dir->delDir()` 递归删除；两处都未过滤 `../`，管理员（或拿到后台会话者）用 `backup=..&file=<相对路径>` 可跨目录读取任意文件，用 `backup=../<目录>` 可递归删除任意目录。

## 原理

- **下载拼接**：`download()` 取 `$_GET['backup']` 与 `$_GET['file']` 仅做 `trim`，拼成 `MT_DATA_PATH . $this->backup_path . $backup_name . '/' . $file`；`file_exists` 后直接 `readfile()` 并设置 `Content-Disposition: attachment`。`backup=..` 使基路径上跳一层，`file` 再指向目标相对路径，即可读取备份目录之外的文件（配置、源码、其他用户数据）。
- **删除拼接**：`del_backup()` 同样取 `$_GET['backup']`，拼成 `MT_DATA_PATH . $this->backup_path . $backup . '/'` 后调用 `Dir->delDir()`；`backup=../s` 使删除目标变成数据目录旁的 `s` 目录，`delDir` 递归删除其下所有文件与子目录。
- **为什么成立**：路径由用户输入直接拼接，没有 `basename`、`realpath` 白名单或 `..` 过滤；备份功能又需要读写这些目录，服务进程权限足够，于是形成“读文件 + 删目录”两个原语。
- **利用价值**：任意文件读取可用于拿数据库配置、Web 配置、其他备份/上传文件中的凭据；任意目录删除可用于删除安装目录、锁文件、其他租户数据，造成数据破坏或迫使重装（重装流程常带新的攻击面）。
- **前提**：需要后台会话（`g=admin&m=backup`）；若后台存在弱口令、SQLi 伪造管理员、越权等，可与本卡组合成完整链。

## 触发条件

- 已获得后台管理员会话（或可调用备份管理接口的权限）。
- 备份管理功能可访问（`m=backup`），备份目录路径可写/可读。
- Web 进程对目标读取/删除路径有相应权限。
- 目标路径存在（下载要求 `file_exists`）。

## 利用步骤

1. 登录后台，进入「工具 → 数据备份」确认备份管理接口与参数（`backup`、`file`）。
2. 任意文件下载：构造 `backup=..`，`file` 指向相对 `MT_DATA_PATH` 的目标，如 `s.txt`、`../config.php`、数据库配置/其他备份文件，观察响应是否为文件内容。
3. 根据读取到的配置/备份内容获取数据库口令、其他系统凭据或源码，继续扩大控制。
4. 任意目录删除：构造 `backup=../<目标目录>`（如 `../s`），调用 `a=del_backup`，响应「操作成功」即递归删除完成。
5. 删除前确认目标路径（避免误删关键系统目录导致不可恢复），必要时先读取目录内容确认。

## PoC

```http
# 跨目录下载（backup=.. 上跳一层，file 指向目标相对路径）
GET /index.php?g=admin&m=backup&a=download&backup=..&file=s.txt HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>

# 响应
HTTP/1.1 200 OK
Content-Disposition: attachment; filename="s.txt"
Content-Type: application/unknown

test
```

```http
# 递归删除任意目录（backup=../s）
GET /index.php?g=admin&m=backup&a=del_backup&backup=../s HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>

# 响应
{"status":1,"msg":"操作成功",...}
```

说明：原文在 Windows + PHP 5.5 环境验证；两个接口均要求后台会话。

## 变体与关联

- [[web-generic-file-inclusion-bosscms-backup-download-id-traversal-readfile]]：同类“备份下载参数穿越 readfile”，不同 CMS 与参数名。
- [[web-generic-file-inclusion-jfinalcms-database-delete-backup-name-traversal]]、[[web-generic-file-inclusion-goldlib-file-controller-delete-traversal]]：同类“备份/文件名参数穿越删除”，本卡把下载与删除两种原语合在同一备份模块。
- 变体：`backup` 或 `file` 加 `....//`、URL 编码 `%2e%2e%2f`、绝对路径（Windows 盘符/UNC）绕简单过滤。
- 后续：读配置拿数据库/云凭据、读其他备份拿源码，或删除目录破坏应用后触发重装流程。
- 边界：后台不可达、备份功能被裁剪、服务进程无权限、目标路径不存在、框架对参数做了 `basename`/白名单校验时失效。

## 检测与防御

- **修复**：对 `backup`/`file` 使用 `basename()` 或白名单校验，禁止 `..`、绝对路径与路径分隔符；拼接后用 `realpath` 确认仍在备份目录内。
- **检测**：备份下载/删除请求中出现 `..`、编码后的 `%2e%2e`、绝对路径；同一后台会话下载备份目录外文件；短时间大量删除操作与目录消失告警。
- **加固**：备份目录与业务目录分离、最小权限；后台操作审计与二次确认；删除操作改为软删除/回收站；定期备份并限制后台账号权限。
