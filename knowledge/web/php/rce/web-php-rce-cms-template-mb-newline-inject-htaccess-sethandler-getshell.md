---
id: web-php-rce-cms-template-mb-newline-inject-htaccess-sethandler-getshell
title: 后台模板管理 $mb 换行注入覆盖 .htaccess：SetHandler application/x-httpd-php 让上传文件当 PHP 解析
type: scenario
domain: web
path: web/php/rce
technique: cms-template-mb-newline-htaccess-sethandler
aliases:
- Mbapp 任意文件写入
- .htaccess 换行注入
- SetHandler 覆盖解析
- 模板名换行注入
- 后台模板 Getshell
- SEMCMS 后台 getshell
tags:
- php
- cms
- file-write
- htaccess
- sethandler
- apache
- rce
- admin
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V827
  verified_at: '2026-11-15T19:10:33+08:00'
  notes: 已对照原文与截图核对：Mbapp 对 index.php 与 hta/{j,d}/.htaccess 两项 file_get_contents→str_replace(<{Template}>,$mb)→file_put_contents，$mb 来自 $_GET['mb']；payload default/%0aSetHandler%20application/x-httpd-php%0a%23/../.. 写入根 .htaccess（图20 实测 .htaccess 出现 SetHandler 行）与 SEMCMS_Template.php 调用链（图21）、单引号被 verify_str 拦截导致 index.php 分支失败均一致；Linux/mod_php/AllowOverride 前提与原文一致。dedup 最高候选 file-upload-htaccess-handler-override 为 new（入口为上传 .htaccess，本卡为后台模板写覆盖），理由成立。未验证点：未复现；原文未给 CMS 版本，未设版本。
---

## 一句话结论

后台模板应用函数 `Mbapp()` 直接把 `$_GET['mb']` 当模板名用于 `file_get_contents()` 的读取路径，并把同一个值替换进模板内容后 `file_put_contents()` 写到 `../index.php` 或根目录 `../.htaccess`；把 `mb` 设为 `default/%0aSetHandler application/x-httpd-php%0a%23/../..`，换行注入会让根 `.htaccess` 多出一条 `SetHandler application/x-httpd-php`，之后上传任意文件（如图片）都会被 Apache 交给 PHP 解析执行，形成后台 GetShell。

## 原理

- **模板应用函数的写文件语义**：`Mbapp($mb,$lujin,$mblujin,$dirpaths,$htmlopen)` 中 `$template="index.php,hta/".$ml."/.htaccess"`，循环对两项分别：
  - `file_get_contents($mblujin.'Templete/'.$mb.'/Include/'.$template_mb[$i])` 读取当前模板对应文件；
  - `$templateUrl = $lujin.str_replace("hta/".$ml."/","",$template_mb[$i])`，`$lujin='../'`，即写到 `../index.php` 或 `../.htaccess`（Web 根目录）；
  - `$output` 把 `<{Template}>` 替换为 `$mb`、`<{dirpaths}>` 替换为参数后，`file_put_contents($templateUrl,$output)` 落盘。
- **换行注入**：`$mb` 完全来自 `$_GET['mb']`。构造 `default/\nSetHandler application/x-httpd-php\n#/../..` 后：
  - 读取路径借助中间的 `/../..` 段回到原模板文件（文章要求 Linux 环境；Windows 不支持跨越不存在的路径），使 `file_get_contents` 仍能取到模板内容；
  - `<{Template}>` 替换会把带换行的 `SetHandler` 指令行插入到 `.htaccess` 内容中，行尾的 `#` 把后续残留路径注释掉，保证配置文件语法有效。
- **为什么能执行**：Apache 的 `SetHandler application/x-httpd-php` 让匹配的文件交给 mod_php 解析。根目录 `.htaccess` 被写入后，随后上传到 Web 根目录（或子树，取决于配置位置）的任意文件——哪怕后缀是 `.jpg`——都会被当作 PHP 执行。
- **失败分支**：若改为 `mb=default/'.phpinfo():.'/..`，替换进 `index.php` 后能形成 `<?php include 'Template/default/'.phpinfo():.'/../Include/...'` 式的代码注入；但本 CMS 的全局 `verify_str()` 会拦截 `$_GET` 中的单引号（黑名单含 `\'`）并直接 `exit`，因此写 `index.php` 的思路不成立，只有不含单引号与被禁词的 `.htaccess` 注入可用。
- **前提限制**：需要已登录后台（模板管理接口 `SEMCMS_Template.php`）；Apache 以模块方式加载 PHP（mod_php）；`AllowOverride` 允许 `.htaccess` 生效；Linux 环境。若使用 PHP-FPM，`SetHandler application/x-httpd-php` 不适用，需要改成对应的 `proxy:unix:...` 指令，利用条件不同。

## 触发条件

- 目标 CMS 使用上述 `Mbapp()` 模板应用逻辑，模板名 `mb` 可由 `$_GET['mb']` 控制且写文件路径不做白名单/规范化。
- 攻击者已取得后台管理员会话（模板管理入口可用）。
- Apache 使用 mod_php（`SetHandler application/x-httpd-php` 生效），且站点根目录 `AllowOverride` 非 `None`，Web 用户对根目录 `.htaccess` 有写权限。
- 目标为 Linux 类系统（支持路径中跨不存在的中间组件回溯，文章的利用条件）。
- 站点存在可上传文件到 Web 根目录或其子目录的功能（图片上传等），用于放置 PHP 代码文件。

## 利用步骤

1. 登录后台，进入模板管理（`SEMCMS_Template.php`），确认 `CF=template` 的模板应用功能可用，并记录当前模板名（如 `default`）。
2. 发送恶意模板应用请求，`mb` 为换行注入串（URL 编码后的 `%0a` 换行、`%23` 为 `#`）：
   `GET /semcms/<后台路径>/SEMCMS_Template.php?CF=template&mb=default/%0aSetHandler%20application/x-httpd-php%0a%23/../..`
3. 检查 Web 根目录 `.htaccess` 内容，确认出现 `SetHandler application/x-httpd-php` 行（其余模板 Rewrite 规则仍完整）。
4. 通过上传功能把带 PHP 代码的图片/文本文件落到 Web 根目录或其子目录，例如内容为 `<?php echo "pwn"; ?>` 的 `x.jpg`。
5. 访问该文件，Apache 按 `.htaccess` 交给 PHP 解析，代码执行；可替换为完整 webshell 或命令执行载荷。
6. 清理时恢复原 `.htaccess` 内容，避免 500 或影响站点。

## PoC

触发请求（后台会话下）：

```http
GET /semcms/N8D3ch_Admin/SEMCMS_Template.php?CF=template&mb=default/%0aSetHandler%20application/x-httpd-php%0a%23/../.. HTTP/1.1
Host: target
Cookie: <后台会话>
```

写入根目录 `.htaccess` 的关键内容（示意）：

```apache
RewriteEngine On
...
SetHandler application/x-httpd-php
#/../..Include/hta/d/.htaccess
```

之后上传 `x.jpg`（内容为 `<?php phpinfo(); ?>`）并访问 `http://target/x.jpg`，PHP 代码被执行。

## 变体与关联

- 变体：若后台过滤不拦单引号，可直接把 PHP 代码经 `mb` 注入模板 `index.php`/其它模板文件，省去 `.htaccess` 步骤。
- 变体：`AddType application/x-httpd-php .jpg` 等写法可替代 `SetHandler`，效果相同。
- 关联：[[web-php-rce-cmseasy-cve-2021-42643-template-save-file-write]]（同为后台模板保存导致的任意文件写，但那条链直接写 PHP 文件）；[[web-generic-file-upload-htaccess-handler-override]]（上传 `.htaccess` 实现解析覆盖，本卡是任意文件写覆盖 `.htaccess`，入口不同）；[[web-php-rce-cmseasy-thirdparty-header-footer-write-php]]（后台配置写文件 → PHP 执行）。

## 检测与防御

- 修复：模板名使用白名单（只允许已安装模板目录名），`mb` 只参与目录选择不参与内容替换；写文件前用 `realpath()` 校验目标必须位于预期模板目录内，禁止 `..`、换行、`#` 等字符。
- 配置：Apache 对站点根目录设置 `AllowOverride None`，关闭 `.htaccess` 解析；或使用 PHP-FPM + 明确 handler 白名单，避免任意 `SetHandler` 生效。
- 文件完整性：监控 `.htaccess`、模板文件的修改（inode/hash/时间戳），对 Web 目录内新增的可写配置文件告警。
- 检测特征：模板管理请求参数中出现 `%0a`/`%0d` 换行、`SetHandler`、`AddType`、`x-httpd-php`、`#` 与 `..` 的组合；`.htaccess` 内容变化；上传目录出现图片后缀但内容为 PHP 代码的文件。
- 权限：Web 用户不应对站点根目录及其配置文件有写权限；后台开启二次认证与操作审计。
