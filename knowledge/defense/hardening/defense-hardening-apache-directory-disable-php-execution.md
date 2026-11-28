---
id: defense-hardening-apache-directory-disable-php-execution
title: Apache 上传/可写目录目录级禁用 PHP 执行：RemoveHandler/RemoveType + php_flag engine off + FilesMatch 拒绝
type: scenario
domain: defense
path: defense/hardening
technique: apache-directory-php-execution-disable
aliases:
- 上传目录禁执行
- .htaccess 禁止 PHP 执行
- RemoveHandler 去 PHP 处理器
- php_flag engine off 加固
- 上传点防 getshell
tags:
- apache
- htaccess
- php
- hardening
- upload
- webshell
- mod-php
- defense
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V706
  verified_at: '2026-11-13T22:20:42+08:00'
  notes: 已对照原文（无图）核对：RemoveHandler/RemoveType 扩展名清单、Options -ExecCGI -Indexes、php_flag engine off、FilesMatch 拒绝均来自原文；已正确指出原文 <Directory>/AllowOverride 不能写入 .htaccess 并给出 vhost 与 .htaccess 两种写法（deny from all 改为 Apache2.4 Require all denied、FilesMatch 补 shtml）；php_flag 仅 mod_php 有效的边界正确；未实际部署验证
---

## 一句话结论

当上传目录必须保留 Web 访问能力、又无法保证文件内容安全时，在该目录的 Apache 配置里移除 PHP 的 handler/type、关闭 mod_php 引擎并用 `FilesMatch` 拒绝 PHP 类扩展名的请求，可以让攻击者即使成功上传 `.php/.phtml/.pht` 等文件也无法执行，是把「上传点 getshell」降级为「上传点只能存静态文件」的目录级兜底加固。

## 原理

- **扩展名到处理器的映射是执行的前提**：Apache 通过 `AddHandler`/`AddType` 把 `.php` 等后缀映射到 PHP 处理器；`RemoveHandler`/`RemoveType` 在目录级删除这些映射后，同样后缀的文件不再交给解释器。
- **`php_flag engine off`**：mod_php 的 `engine` 指令是 `PHP_INI_ALL`，可在目录配置中关闭该目录的 PHP 解析，PHP 文件退化为普通静态文件。
- **`<FilesMatch>` + `Require all denied`**：在映射被移除之前先把 PHP 类扩展名的请求整体拒绝，避免「关掉解析后源码被明文下载」的副作用（`php_flag engine off` 单独使用会泄露源码，见关联卡）。
- **`Options -ExecCGI -Indexes`**：禁止该目录执行 CGI 脚本、禁止目录索引列出上传内容，减少其他脚本型载荷与文件枚举面。
- **配置层级**：原文把 `RemoveHandler/RemoveType/php_flag` 与 `<Directory>`、`AllowOverride None` 写在一起。注意 `<Directory>`、`AllowOverride` 只能出现在 Apache 主配置/vhost 中，不能写进 `.htaccess`；`.htaccess` 版本只保留 `Options`、`RemoveHandler`、`RemoveType`、`php_flag`、`<FilesMatch>` 等指令。最稳妥的是在 vhost 的 `<Directory "/var/www/html/upload">` 中配置并设 `AllowOverride None`，让上传目录内的 `.htaccess` 无法反向覆盖。
- **为什么有效**：文件上传漏洞的最终危害依赖「上传的文件被 Web 服务器执行」。目录级禁用执行把攻击者可控的写入面与代码执行面切断；即使后缀黑名单被 `.phtml`、`.php5`、末尾空格等绕过，请求也会在 Apache 层被拒绝或按静态文件处理。

## 触发条件

- Apache + mod_php（`php_flag` 仅在 mod_php 下有效）；PHP-FPM 环境需改用 `RemoveHandler`/`SetHandler` 或 `<FilesMatch>` 拒绝。
- 对目标目录有配置权限：可直接编辑 vhost（推荐），或 `AllowOverride` 允许 `.htaccess` 使用 `FileInfo`/`Options`。
- 上传目录需要保留图片等静态文件访问，因此不能整目录 404/403。
- 站点业务不依赖该目录执行 PHP（上传目录本就不应执行脚本）。

## 利用步骤

1. 确认上传目录路径与 Web 服务器类型（`httpd -M | grep php`、`phpinfo` 等），区分 mod_php 与 PHP-FPM。
2. 在 vhost 中为上传目录添加 `<Directory>` 块（或在该目录放 `.htaccess`），写入禁用执行指令。
3. 重载 Apache（`apachectl configtest && systemctl reload httpd`）。
4. 上传一个测试 PHP 文件，请求确认既不执行、也不以源码形式返回（被 `FilesMatch` 拒绝）。
5. 确认正常图片仍可访问、目录索引被关闭；检查 `.htaccess` 本身不能被上传覆盖。
6. 把同一策略推广到所有可写目录（缓存、头像、附件、编辑器上传目录等）。

## PoC

vhost 版本（推荐，`AllowOverride None` 防止被上传的 `.htaccess` 覆盖）：

```apache
<Directory "/var/www/html/upload">
    Options -ExecCGI -Indexes
    AllowOverride None
    RemoveHandler .php .phtml .php3 .pht .php4 .php5 .php7 .shtml
    RemoveType .php .phtml .php3 .pht .php4 .php5 .php7 .shtml
    php_flag engine off
    <FilesMatch ".+\.(ph(p[3457]?|t|tml)|shtml)$">
        Require all denied
    </FilesMatch>
</Directory>
```

上传目录内 `.htaccess` 版本（仅在 `AllowOverride FileInfo Options` 时生效）：

```apache
Options -ExecCGI -Indexes
RemoveHandler .php .phtml .php3 .pht .php4 .php5 .php7 .shtml
RemoveType .php .phtml .php3 .pht .php4 .php5 .php7 .shtml
php_flag engine off
<FilesMatch ".+\.(ph(p[3457]?|t|tml)|shtml)$">
    Require all denied
</FilesMatch>
```

## 变体与关联

- **PHP-FPM 环境**：`php_flag` 无效。用 `RemoveHandler .php` 去掉 FPM 的 `SetHandler "proxy:unix:..."` 映射，或在 `<FilesMatch>` 中 `Require all denied`；也可为上传目录单独指定不执行 PHP 的 location（nginx 侧 `location ~ \.php$ { deny all; }`）。
- **与源码泄露的边界**：单用 `php_flag engine off` 会让该目录的 PHP 源码以静态文件返回，攻击者可下载配置中的数据库口令；必须叠加 `FilesMatch` 拒绝，参见 [[web-php-htaccess-engine-off-source-disclosure]]。
- **与上传解析漏洞的关系**：攻击侧用 `.htaccess` 重新启用处理器或 `AddHandler cgi-script` 绕过禁用函数，参见 [[web-generic-file-upload-htaccess-handler-override]] 与 [[web-php-rce-htaccess-cgi-addhandler-bypass-disable-functions]]；防守侧的对策是禁止上传 dotfile/`.htaccess`/`.user.ini` 并在 vhost 层锁死 `AllowOverride None`。
- **其他兜底**：上传重命名随机化 + 强制后缀白名单、文件内容魔数校验、把上传目录放到独立域名/对象存储（不同源、不解析 PHP）。

## 检测与防御

- 验证配置：上传测试文件确认不可执行且不可下载源码；`apachectl -S`/`configtest` 检查配置生效范围。
- 防反向覆盖：上传逻辑拒绝 `.htaccess`、`.user.ini`、`.htaccess.*` 等文件名；服务器层 `AllowOverride None` 优先于目录内 `.htaccess`。
- 监控：对可写目录中出现的 `.htaccess`/`.user.ini` 变更告警（文件完整性监控），并定期比对 vhost 配置。
- 最小权限：上传目录以只读方式挂载给 Web 进程（若业务允许），从文件系统层阻止新文件写入。
