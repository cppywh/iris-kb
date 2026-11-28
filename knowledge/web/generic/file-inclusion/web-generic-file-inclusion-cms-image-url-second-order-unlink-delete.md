---
id: web-generic-file-inclusion-cms-image-url-second-order-unlink-delete
title: 后台图片 URL 先入库后 unlink 的二次任意文件删除：images_url 存 ../rmme.txt，删除图片时删根目录文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: second-order-image-url-unlink-deletion
aliases:
- 二次任意文件删除
- 先入库后 unlink
- images_url 路径穿越
- Delfile unlink
- 后台图片删除任意文件
- 存储型文件删除
tags:
- php
- cms
- arbitrary-file-delete
- second-order
- path-traversal
- unlink
- admin
- code-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V827
  verified_at: '2026-11-15T19:10:35+08:00'
  notes: 已对照原文与截图核对：添加图片时 images_url 仅 test_input（str_replace%/trim/stripslashes/htmlspecialchars，不删..）→AntAdd INSERT sc_images；删除时 select * from sc_images WHERE ID in ($area_arr)、Delfile($row['images_url']) 依次 file_exists→unlink→str_replace('prdoducts/','prdoducts/small/')→unlink 再删一次（图29 代码一致，含源码中的 prdoducts 拼写）；../rmme.txt 入库后删根目录文件的演示（图23/24）成立。dedup 候选 cmseasy/ibos/wuzhicms/lmxcms 均为一次性参数直传或另一入口，非二次存储型同链，理由成立。未验证点：未复现；原文未给版本号。
---

## 一句话结论

后台添加图片时 `images_url` 只经 `test_input()`（不删 `..`）就 INSERT 入库，删除图片时按 AID 查出 `images_url` 传给 `Delfile()`，后者 `file_exists()` 后直接 `unlink()`，没有任何路径过滤；先添加 `../rmme.txt` 再删除该图片，就能删掉站点根目录下的 `rmme.txt`——典型的二次（存储型）任意文件删除。

## 原理

- **二次漏洞结构**：危险值不是在同一次请求中直接进入 sink，而是先被持久化（数据库/缓存），之后由另一个功能取出并消费。入库点只做了 `test_input()`（`str_replace("%"...)`、`trim`、`stripslashes`、`htmlspecialchars`），这些处理都不会删除 `..` 或路径分隔符；`AntAdd()` 只是把值拼进 `INSERT INTO sc_images (field) VALUES (...)`，也没有针对路径做校验。
- **消费点的 sink**：删除图片时执行 `select * from sc_images WHERE ID in ($area_arr)`，对每行调用 `Delfile($row['images_url'])`；`Delfile()` 先 `file_exists($filename)`，存在则 `unlink($filename)`，之后还会尝试把 `prdoducts/` 替换为 `prdoducts/small/` 再删一次，全程无 `realpath`/基目录前缀检查。
- **为什么能穿越**：`images_url` 是相对路径，`../rmme.txt` 经 `unlink` 相对当前工作目录（通常是站点入口目录）解析，跳出图片目录到达站点根；只要 Web 用户对目标文件有写/删除权限即可。
- **危害边界**：`file_exists` 限制了只能删除已存在且 Web 用户有权限的文件；但可删除 `install.lock`（触发重装）、配置文件、`.htaccess`、缓存与日志，为后续攻击铺路；删除范围可随 `../` 层数扩大，直到文件系统权限边界。

## 触发条件

- 攻击者已登录后台图片管理功能（`SEMCMS_Images.php` 类入口）。
- 添加图片的表单允许手工填写图片 URL/路径字段（`images_url`），且服务端不校验 `..`。
- 删除功能会把数据库中的路径原样交给 `unlink`/删除函数，不做路径规范化。
- Web 进程用户对目标文件有删除权限（通常对站点目录有写权限）。

## 利用步骤

1. 进入后台「图片上传/图片管理」，在图片路径字段填入 `../rmme.txt`（或 `../../config.php`、`../install.lock` 等目标），名称任意，提交保存。
2. 服务端仅做 `test_input()` 后把 `../rmme.txt` 写入 `sc_images.images_url`；页面出现对应图片记录。
3. 勾选该图片记录执行「删除选中」（或对应删除操作），请求携带记录 ID（`AID`/`area_arr`）。
4. 删除逻辑查询该 ID 的 `images_url`，把 `../rmme.txt` 传给 `Delfile()`，`file_exists` 为真后 `unlink` 删除站点根目录文件。
5. 验证目标文件是否存在（如重新访问/对比前后）；可重复添加-删除以删除多个目标。

## PoC

```http
# 1) 添加图片，images_url 写入穿越路径
POST /semcms/<后台路径>/SEMCMS_Images.php?CF=Images&Class=add HTTP/1.1
Content-Type: application/x-www-form-urlencoded

images_name=test&images_url=../rmme.txt&category_name=1

# 2) 删除该图片记录（ID 由列表获得）
GET /semcms/<后台路径>/SEMCMS_Images.php?CF=Images&Class=Deleted&AID=<ID> HTTP/1.1
```

对应 sink 逻辑：

```php
$row = mysqli_fetch_array($query);           // images_url = '../rmme.txt'
Delfile($row['images_url']);                 // file_exists 后 unlink('../rmme.txt')
```

## 变体与关联

- 变体：同一 `images_url` 字段若被其它功能（下载、包含、复制）复用，可形成二次任意文件读取/包含；入库后触发点越多，危害越大。
- 变体：其它「先存路径、后删除」的功能（头像、附件、备份、模板）同样适用本思路。
- 关联：[[web-generic-file-inclusion-bosscms-ueditor-delete-path-traversal-unlink]]（删除接口直接路径穿越，同类 sink 但非二次）；[[web-generic-file-inclusion-goldlib-file-controller-delete-traversal]]、[[web-generic-file-inclusion-whir-ezoffice-deletefile-traversal-delete]]（其它 CMS 的 unlink 穿越删除）。

## 检测与防御

- 修复：入库前和删除前都校验路径——`basename()` 取文件名、限定在固定上传目录内、`realpath()` 后校验前缀，禁止 `..`、绝对路径与空字节。
- 设计：数据库只存文件名/相对 ID，不存可执行路径；删除时由服务端按 ID 拼接受控目录。
- 权限：Web 用户不应对站点根目录、配置文件、`install.lock` 有写/删除权限；上传目录与配置目录分离。
- 检测特征：图片/附件路径字段出现 `../`、`..\`、绝对路径；删除请求对应的记录路径越出上传目录；`install.lock`、`.htaccess`、配置目录文件被删除的完整性告警。
