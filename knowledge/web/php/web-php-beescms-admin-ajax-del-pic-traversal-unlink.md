---
id: web-php-beescms-admin-ajax-del-pic-traversal-unlink
title: beescms 后台 admin_ajax.php?action=del_pic 把 value 拼在 upload/ 后直接 unlink：../ 目录穿越删除任意文件
type: scenario
domain: web
path: web/php
technique: concatenated-upload-prefix-traversal-unlink
aliases:
- beescms 任意文件删除
- del_pic 删除文件
- value=../ 删除
- unlink 目录穿越
- 后台删 install.lock
tags:
- php
- file-delete
- arbitrary-file-deletion
- path-traversal
- unlink
- backend
- cms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V794
  verified_at: '2026-11-15T01:54:14+08:00'
  notes: 已对照原文与图29-30核对：del_pic 将 value 拼到 CMS_PATH.'upload/' 后 @unlink，value=../1.txt 删除根目录文件并回显 图片成功删除 与原文一致；value 取自 $_REQUEST['value'] 按原文转述（截图未含顶部赋值）；未复跑。
---

## 一句话结论

beescms 后台 `admin/admin_ajax.php?action=del_pic` 直接执行 `$file=CMS_PATH.'upload/'.$value; @unlink($file);`，`value` 来自 `$_REQUEST` 且没有任何路径归一化或 `basename` 限制；传入 `value=../1.txt` 即可用 `../` 逃出 `upload/` 目录，删除站点根目录及更大范围内的任意文件。

## 原理

- 代码形态：`$file=CMS_PATH.'upload/'.$value; @unlink($file); die("图片成功删除");`。`CMS_PATH` 是站点根目录，正常 `value` 应是上传图片的相对名，最终路径落在 `<root>/upload/` 下。
- `unlink()` 按文件系统路径解析，`..` 会在拼接后的字符串中被内核正常解析；代码只做了字符串拼接，没有 `realpath()` 归一化，也没有检查结果是否仍以 `<root>/upload/` 开头，因此 `CMS_PATH.'upload/../1.txt'` 等价于 `<root>/1.txt`，多层 `../../` 可以继续向上逃出站点目录（受进程权限限制）。
- `$_REQUEST` 同时合并 GET/POST/Cookie，任一位置传入 `value` 都能触发；`value` 没有扩展名白名单，也不要求文件确实在 `upload/` 中。
- `@` 只是抑制 `unlink` 的错误输出，不会阻止删除；删除成功与失败都会返回「图片成功删除」，但攻击者可据此知道请求已到达删除逻辑。
- 可复用价值：这是「拼接固定上传目录 + 未校验穿越」的典型任意文件删除形态，常见的 `str_replace('../','')` 单次替换还能用 `....//`、`%2e%2e%2f` 或 Windows 反斜杠二次绕过。

## 触发条件

- 攻击者持有后台会话（或通过登录注入/会话覆盖获得），后台管理员权限可访问 `admin_ajax.php`。
- `action=del_pic` 分支存在且 `value` 未做 `basename`/白名单/真实路径校验。
- Web 进程对目标文件有删除权限（同用户或更高权限）。

## 利用步骤

1. 登录后台，构造 `action=del_pic` 请求，先用一个可确认的文件验证：在站点根目录放 `1.txt`，请求 `value=../1.txt`，返回「图片成功删除」后确认文件消失。
2. 按需替换目标路径：
   - 删除安装锁 `value=../data/install.lock`（若存在）可使安装程序重新可访问，进而重置管理员；
   - 删除 `value=../data/confing.php`（该 CMS 配置文件名为此拼写）可让站点进入未安装状态或造成配置丢失；
   - 删除模板/缓存/上传目录下的脚本，破坏站点或清除日志。
3. 若目标是站点目录之外，继续增加 `../`：`value=../../etc/passwd`（Linux）或 `value=..\\..\\Windows\\win.ini`（Windows，需注意实际路径分隔符）。
4. 删除后访问对应功能（如 `/install/`）验证影响；必要时重复删除多个文件。

## PoC

```http
GET /admin/admin_ajax.php?action=del_pic&value=../1.txt HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>
```

```text
# 响应
图片成功删除
```

```text
# 删除站点根目录下的 install.lock（示例）
/admin/admin_ajax.php?action=del_pic&value=../data/install.lock
```

## 变体与关联

- 变体：`upload/` 前缀可能是其它相对目录（`uploads/`、`attachment/`），按实际路径调整 `../` 层数。
- 变体：过滤只删除一次 `../` 时，用 `....//....//1.txt` 或 `..%2f..%2f1.txt` 让替换后重新组合出穿越序列；Windows 下尝试 `..\\`。
- 关联：[[web-php-cmseasy-image-deleteimg-dir-traversal-file-delete]]、[[web-php-wuzhicms-attachment-del-url-arbitrary-file-delete]] 是不同 CMS 上的同类「后台删除接口穿越」；本卡是 `upload/` 前缀 + `unlink` 的最简形态。
- 边界：`basename($value)`、`realpath` 后校验前缀、白名单扩展名或文件 ID 映射时失效；目标文件只读或 Web 进程无权限时无法删除。

## 检测与防御

- 检测：`admin_ajax.php` 的 `value` 出现 `../`、`..\\`、`%2e%2e`、绝对路径；短时间内多个删除请求；关键文件（安装锁、配置、日志）消失。
- 修复：删除前用 `basename()` 取文件名，或把 `value` 映射为数据库中的上传记录 ID；`realpath()` 归一化后强制校验路径位于上传目录内。
- 加固：上传目录与配置/程序目录分离，Web 进程最小权限；关键文件做只读与备份；删除操作加 CSRF 与审计日志。
