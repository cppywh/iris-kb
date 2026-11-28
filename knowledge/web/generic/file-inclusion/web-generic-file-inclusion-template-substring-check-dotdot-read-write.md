---
id: web-generic-file-inclusion-template-substring-check-dotdot-read-write
title: 后台模板管理只校验路径包含 template 子串：template/../ 绕过实现目录外任意文件读取与写入
type: scenario
domain: web
path: web/generic/file-inclusion
technique: template-substring-check-dotdot-traversal-rw
aliases:
- strpos template 校验绕过
- template/../ 路径穿越
- 模板管理任意文件读写
- addFile 路径穿越
- 正向子串校验失效
tags:
- php
- path-traversal
- arbitrary-file-read
- arbitrary-file-write
- template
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
  verified_at: '2026-11-16T03:22:07+08:00'
  notes: 已对照原文与图01-07核对：addFile() 的 strpos($dir,'template')===false 正向子串校验、$root=public/、file_get_contents 读回显与图04 path=template/../index.php、图05 编辑器显示 index.php 源码一致；POST 分支 file_put_contents 覆盖后 rename 的写风险与源码一致（原文无 POST 实测，卡内已标注）。dedup 对 lmxcms 模板编辑卡为 likely_duplicate，但后者无任何路径校验，本卡核心是『必须包含 template』的正向子串校验被 template/../ 绕过，按 --force 保留为不同校验模式变体。原文未标注受影响版本，未设置 affected_versions。
---

## 一句话结论

后台模板管理的文件新建/编辑接口用 `strpos($dir, 'template') === false` 判断「路径必须包含 template 子串」来限定模板目录，但子串存在与目录归属无关：提交 `path=template/../index.php` 既包含 `template` 又通过 `../` 跳出模板目录，GET 分支的 `file_get_contents` 会把任意文件读取并回显到编辑器；同类拼接上的 POST 分支还对文件执行 `file_put_contents` 与 `rename`，存在模板目录外任意文件写入/覆盖风险。

## 原理

- **正向子串校验的缺陷**：代码要求路径字符串中出现过 `template` 才放行，检查的是「子串是否存在」，而不是「规范化后的绝对路径是否仍位于模板目录内」；攻击者在穿越前缀里带一个 `template/` 目录即可满足检查，随后用 `../` 回到上级。
- **路径拼接**：`$dir = rtrim(I('get.path'), '/')` 后直接 `$path = $root . str_replace('/', DIRECTORY_SEPARATOR, $dir)`，`$root` 为 `public/` 目录；`public/template/../index.php` 经文件系统解析等于 `public/index.php`，`public/template/../../config/...` 可继续跳出 Web 根。没有 `realpath()`/`getCanonicalPath()` 归一化，也没有对 `..` 的替换。
- **读 sink**：若 `is_file($path)`，代码执行 `file_get_contents($path)` 并把内容作为 `info.content` 渲染进编辑器；读取对象不受扩展名限制，可直接拿到入口 `index.php`、配置、数据库口令等源码/敏感文件。
- **写 sink（代码级）**：POST 分支同样用该路径，若目标已存在则先 `file_put_contents($path, $content)` 写内容，再计算新文件名 `$new` 并检查其扩展名是否属于 `js/html/css/txt/json` 后 `rename($path, $new)`。写入发生在扩展名检查之后、重命名之前，且检查的是新文件名而非 `$path`：可覆盖任意已存在文件的內容（含 PHP 文件），再尝试改名；即使 `rename` 失败（如目标已存在），`file_put_contents` 的覆盖已经生效。若目标是目录，则按 `$name` 新建文件，扩展名受白名单限制。
- **利用面**：后台模板管理通常只有管理员可见，但弱口令、SQL 注入拿到的管理员会话、CSRF 或越权都可触达；读文件可进一步获取数据库配置与源码线索，写文件可用于覆盖前端 JS/HTML 形成存储型 XSS、破坏配置或在可行条件下落地脚本。

## 触发条件

- 已取得后台管理员会话（或可访问模板管理功能的权限）。
- 目标模板接口的路径参数只做「必须包含 template」的正向子串校验，未做路径规范化与前缀校验；参数同时可被 `../` 穿越。
- Web 进程对目标读取/写入路径有相应权限；写入时目标文件已存在或目标目录可写。

## 利用步骤

1. 登录后台进入「模板管理 → 新建文件」，抓取 `GET /admin/Template/addFile.html?path=template` 请求，确认参数名与实际基础目录（页面源码中 `新建文件` 链接会回显该参数）。
2. 读文件：把 `path` 改为 `template/../index.php`，观察响应编辑器是否显示入口文件源码；按目录层级增加 `../`，读取 `template/../../config/database.php`、`.env` 等配置。
3. 若响应无回显，改用报错差异或结合其它回显点判断文件是否存在。
4. 写文件（代码级验证）：抓取同一接口的 POST 请求，`path` 指向已存在目标（如 `template/../index.php`），`name` 填一个白名单扩展名的新文件名（如 `x.html`）以通过新文件扩展名检查，`content` 为要写入的内容；观察覆盖是否生效及是否发生重命名。
5. 获得配置/源码中的数据库凭据后横向扩大控制；写前端资源时可构造同源存储型 XSS 投递给管理员。

## PoC

任意文件读取（原文实测，响应编辑器显示 `index.php` 源码）：

```http
GET /admin/Template/addFile.html?path=template/../index.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>
```

读取更深层配置（按实际目录层级调整）：

```http
GET /admin/Template/addFile.html?path=template/../../config/database.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>
```

写入/覆盖为代码级结论，原文未给出 POST 实测请求；复现时需用后台会话提交 `path`、`name`、`content` 三个字段并确认目标文件先存在。

## 变体与关联

- 同类「后台模板管理穿越读写」但校验方式不同的案例：[[web-php-rce-kitecms-template-fileedit-path-traversal-write-read]]（file_exists 短路 + 字符串包含）、[[web-generic-file-inclusion-ofcms-template-read-write-path-traversal]]（无校验直接拼接）、[[web-generic-file-inclusion-jfinalcms-template-controller-traversal-read-write-delete]]（逗号转斜杠）。
- 本卡的关键差异是「正向子串校验」被 `template/../` 绕过，审计时看到 `strpos($dir,'xxx') === false` 这类「必须包含某目录名」的检查应优先测试该模式。
- 背景：同类 CMS 常在 `public/` 下布置入口，模板目录与配置文件均在相邻层级，`../` 一到两级即可触达。

## 检测与防御

- **路径规范化**：先把用户输入拼成绝对路径并 `realpath()`/`normalize()`，再校验是否以模板根目录为前缀；拒绝包含 `..`、绝对路径、分隔符变化的输入。
- **白名单映射**：模板文件按「模板 ID + 文件 ID」从数据库/映射表取真实路径，不接受客户端直接传路径。
- **权限**：模板管理仅对必要角色开放；后台写操作增加 CSRF 防护与二次确认。
- **检测**：后台请求参数中出现 `template/../`、`..%2f` 等穿越特征；同一会话短时间读取配置文件或重命名模板外文件时告警。
