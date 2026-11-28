---
id: web-generic-file-inclusion-muyucms-admin-three-endpoints-arbitrary-delete
title: MuYuCMS 后台三处文件删除接口路径不校验：filedelur、tb+name 与 delete_node 穿越 unlink 任意文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: muyucms-admin-filesdel-sqldel-delete-node-traversal-delete
aliases:
- MuYuCMS 任意文件删除
- 木鱼CMS 删除任意文件
- filesdel filedelur
- sqldel tb name
- editor delete_node
- 后台附件删除穿越
tags:
- php
- cms
- muyucms
- path-traversal
- arbitrary-file-delete
- authenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T09:59:52+08:00'
  notes: 已对照原文全部30图核对：图3/4 filesdel filedelur（原文实测 /../../s.txt，PoC已按原文修正）、图5 picdel裸unlink、图6-8 sqldel tb+name（原文实测 tb=../../..，已修正）、图9-11 delete_node（直接路径报错、template/../../ 成功）；已修正PoC层数与路径示例。原文未标注受影响版本，未设versions。dedup top候选dir_list为目录列举、非同链，--force理由成立；dup-scan无本卡pair。未执行文中PoC。
---

## 一句话结论

MuYuCMS 后台三处文件删除功能都把请求参数直接拼进文件路径后交给删除函数：附件管理的 `filesdel`/`picdel` 把 `filedelur`/`picdelur` 拼到 `root_path + public` 后面 `unlink`；数据库备份的 `sqldel` 用 `tb` 拼出备份目录、`name` 作文件名交给 `Backup::delFile`；editor 的 `delete_node` 则把 `path` 和 `type` 直接交给 `File::deleteFile`/`File::deleteDir`。登录后台后给参数加 `../` 即可删除 `public` 目录之外、Web 进程可写的任意文件；`delete_node` 还需要用 `template/../..` 形式的路径通过它按原始字符串做的模板目录检查。

## 原理

- **附件管理 filesdel**：删除代码为 `$filedelurl = Env::get('root_path') . "public" . $request->param('filedelur'); $res = unlink($filedelurl);`。参数没有 `basename`、没有 `..` 过滤、没有 `realpath` 前缀校验，基准目录固定为 `<站点根>/public`，`../` 层数按目标位置调整；原文实测传 `filedelur=/../../s.txt` 回跳两级删除 `s.txt`；同一控制器里图片删除 `picdel` 的 `picdelur` 是同一写法，代码中两处红框标注的都是裸 `unlink`。
- **数据库备份 sqldel**：控制器把 `input('post.tb')` 与 `input('post.name')` 原样使用：`$config = ['path' => './public/data/'.$table.'/']; $backup = new Backup($config); $res = $backup->delFile($name);`。`tb` 决定「备份目录」字符串，`name` 直接作为该目录下的文件名；`tb=../../..` 让 `./public/data/` 之后连续回跳，`delFile($name)` 里的 `unlink` 最终落在目标文件上。原文实测 `name=jiug.php&tb=../../..` 返回删除成功。
- **editor delete_node**：`delete_node($path, $type)` 中 `type == 'file'` 走 `File::deleteFile($path)`，`type == 'folder'` 走 `File::deleteDir($path)`（递归删目录）。原文对照实验显示：直接传绝对路径 `F:/.../MuYuCMS-master/s.php` 会被拒绝并报错；把同一路径写成 `F:/.../MuYuCMS-master/template/../../s.php` 就能成功删除。说明入口处存在一个按原始字符串匹配 `template` 目录（前缀/包含）的检查，且没有在检查前做规范化，`template/../..` 既满足字符串检查、经文件系统解析后又逃逸到模板目录之外。
- **为什么成立**：三处删除分别是「拼接后直接 unlink」「用户控制目录字符串」「未归一化的路径检查」，安全边界都被放在字符串层而不是解析后的绝对路径上；后台会话一旦丢失（弱口令、SQL 注入、CSRF），删除原语即可被非预期使用者调用。
- **影响边界**：被删除对象限于 Web 进程有删除权限的文件与目录。可删 `install.lock`（若安装目录仍在，可能重新进入安装流程）、站点配置/备份文件、同机其他站点文件等；`delete_node` 的 `folder` 分支可递归删除目录。

## 触发条件

- 已登录 MuYuCMS 后台并具备附件管理、数据库管理或模板在线编辑权限（原文均为后台管理员会话）。
- Web 进程对目标文件/目录有删除权限；Windows 下即 PHP 进程账户权限。
- `delete_node` 的 `path` 需保留 `template` 路径段（如 `template/../../`）以通过按字符串做的目录检查。

## 利用步骤

1. 附件管理：后台删除图片/文件时抓包，得到 `POST /admin.php/accessory/filesdel.html`（或 `picdel`），把 `filedelur` 改成相对 `public` 的穿越路径。
2. 数据库备份：在数据备份列表删除备份文件时抓包，`POST /admin.php/database/sqldel.html`；把 `tb` 改成若干级 `..`，`name` 改成目标文件名。
3. 模板在线编辑：直接请求 `/editor/index.php?a=delete_node&path=<绝对路径>&type=file`；路径中保留 `template/` 段并用 `../` 回跳，按目标层级调整层数；`type=folder` 可递归删除目录。
4. 观察响应确认删除成功（`filesdel` 返回 `code=1`，`sqldel` 返回 `code=200`，`delete_node` 返回「删除文件[路径]成功」）。

## PoC

```http
POST /admin.php/accessory/filesdel.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
Content-Type: application/x-www-form-urlencoded

filedelur=/../../s.txt
```

```http
POST /admin.php/database/sqldel.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
Content-Type: application/x-www-form-urlencoded

name=jiug.php&tb=../../..
```

```http
GET /editor/index.php?a=delete_node&path=F:/phpStudy/PHPTutorial/WWW/MuYuCMS-master/template/../../s.php&type=file HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
```

`delete_node` 的绝对路径与回跳层数需按目标实际目录调整；`type=folder` 时删除目录（递归）。

## 变体与关联

- `filesdel` 与 `picdel` 同型：一个是附件文件 `filedelur`，一个是图片 `picdelur`，都拼在 `root_path + public` 后直接 `unlink`。
- `sqldel` 的 `tb` 允许完全控制备份目录字符串，若目标版本对 `name` 扩展名有额外要求，可保留真实备份文件名并用 `tb` 穿越到目标目录。
- 同类「后台备份/附件删除参数穿越」：[[web-generic-file-inclusion-tuzicms-database-delsqlfiles-unlink]]（sqlfilename 拼 unlink）、[[web-generic-file-inclusion-lmxcms-file-delete-fid-path-unlink]]（fid#####path 未过滤）、[[web-generic-file-inclusion-mydecms-delete-path-ids-traversal]]（ids 逗号列表）。
- `delete_node` 的检查形态与 [[web-generic-file-inclusion-template-substring-check-dotdot-read-write]] 相同：只校验路径字符串包含 template、不做 realpath 归一化，`template/../` 即可绕过。
- 同 CMS 的 editor 模块另有目录列举与写文件链：[[web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal]]、[[web-php-rce-muyucms-editor-save-file-file-key-write]]。

## 检测与防御

- **服务端**：删除接口不接受客户端传路径，改为「资源 ID → 服务端查真实路径」；确需路径时先拼成绝对路径再 `realpath`，校验结果仍在允许目录前缀内，拒绝 `..`、绝对路径与分隔符变体。
- **修复**：`filesdel`/`picdel` 的 `filedelur` 只接受 `public` 下的相对路径并对结果做前缀校验；`sqldel` 的 `tb` 用白名单表名、`name` 用 `basename` 并校验为备份目录内文件；`delete_node` 在检查前 `realpath` 归一化。
- **权限**：删除功能仅对必要管理员开放；后台操作加 CSRF 防护与二次确认。
- **检测**：审计后台删除请求参数中的 `..`、盘符、`template/../` 特征；监控 Web 进程对站点根之外文件/目录的 unlink；`install.lock`、配置文件、备份文件的异常删除告警。
