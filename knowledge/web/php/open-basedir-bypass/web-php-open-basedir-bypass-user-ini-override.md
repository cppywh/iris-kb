---
id: web-php-open-basedir-bypass-user-ini-override
title: PHP .user.ini 覆盖 open_basedir：FastCGI 逐目录 INI 解析把限制放宽到根目录
type: scenario
domain: web
path: web/php/open-basedir-bypass
technique: php-user-ini-open-basedir-override
aliases:
- .user.ini 绕过 open_basedir
- 宝塔 open_basedir 绕过
- 上传 .user.ini 突破目录限制
- user_ini 放宽 open_basedir
- open_basedir=:/
tags:
- php
- open_basedir
- user-ini
- fastcgi
- baota
- bypass
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V823
  verified_at: '2026-11-15T17:35:32+08:00'
  notes: 已对照原文全文与 28 张图核对：旁站 PHP7/宝塔环境、上传 .user.ini（open_basedir=:/）与同目录 user.php 后突破目录限制、看到 228 个站点目录并读取目标站 e/config/config.php 均与原文一致；本机 php-cgi 7.3.4 实测子目录 .user.ini 覆盖父目录 open_basedir 值，覆盖方向成立。未验证点：原文仅在该宝塔 PHP7.0.33 环境验证一次，更高 PHP 版本与 user_ini.cache_ttl 等待行为未复测；frontmatter 无 sources/source_url；技术类卡不适用 affected_versions。
---

## 一句话结论

在宝塔/PHP-FPM 等 CGI/FastCGI 环境中，站点根目录的 `.user.ini` 用 `open_basedir` 把 PHP 限制在站点目录内；攻击者只要在已能执行 PHP 的子目录里写入自己的 `.user.ini`（`open_basedir=:/`），PHP 在请求启动时会按脚本所在目录链重新应用逐目录 INI 设置，更深目录的配置覆盖站点根的受限值，后续请求即可读写整台文件系统。

## 原理

- PHP 的 per-directory INI 机制：CGI/FastCGI SAPI 每次请求启动时，从文档根到被请求脚本所在目录逐级查找 `user_ini.filename`（默认 `.user.ini`），把其中指令按 PHP_INI_PERDIR 语义应用；目录越深越后应用，因此子目录的 `.user.ini` 会覆盖站点根的值。
- `open_basedir` 的模式是 `PHP_INI_ALL`（包含 PERDIR 位），所以可以写进 `.user.ini`；`ini_set('open_basedir', ...)` 在运行时只允许“窄化”，但 `.user.ini` 的逐目录配置在请求启动阶段应用，不经过这条窄化检查——这是“覆盖并放宽”能成立的关键差异。
- 宝塔面板的“防跨站攻击”就是在每个站点根写 `.user.ini`：`open_basedir=/www/wwwroot/<站点>/:/tmp/`。它防的是同一 PHP-FPM 池内跨站点读文件，但对**站点内部更深目录**的 `.user.ini` 没有防护。
- 攻击者已获得站点内 PHP 执行（webshell、上传、包含、模板写入等），但 `open_basedir` 使 `file_get_contents('/www/wwwroot/其他站/config.php')`、`scandir('/')` 触发限制。此时在**自己脚本同目录**写入 `.user.ini`，内容 `open_basedir=:/`，再请求该目录下任意 PHP；新请求应用该值后，`/` 进入允许范围（`:` 分隔出的空项被忽略，`/` 本身覆盖所有绝对路径），限制等于解除。
- 该限制一直是用户态的文件函数前缀校验，不是进程级隔离：PHP 进程本身仍以 www 用户拥有整盘读权限；配置一旦被放宽，同一进程立刻能访问整盘。
- 生效细节：`.user.ini` 受 `user_ini.cache_ttl`（默认 300 秒）缓存，写入后可能要等缓存过期或触发新请求；`user_ini.filename` 置空/禁用时此法失效。所依据的案例环境为 PHP 7.0.33 + PHP-FPM（宝塔），写入后下一次请求即读到放宽后的值。

## 触发条件

- PHP 以 CGI/FastCGI（PHP-FPM）运行，`user_ini.filename` 未被禁用（默认 `.user.ini`）。
- 攻击者已在站点文档根内某目录获得 PHP 代码执行，且对该目录有写权限（能落 `.user.ini` 和一个 PHP 脚本）。
- `open_basedir` 设置在站点根（宝塔 `.user.ini` 或 php.ini），而攻击者脚本位于更深的子目录，才有“更深配置覆盖”的机会。
- 目标 PHP 版本未对 `.user.ini` 中的 `open_basedir` 做额外收紧；案例在 PHP 7.0.33 验证，更高版本需实测。

## 利用步骤

1. 通过 webshell/上传/包含获得站点目录内 PHP 执行，读取 `phpinfo()` 或 `ini_get('open_basedir')`，确认限制路径与 PHP SAPI。
2. 在可写且可执行的目录（webshell 所在目录、上传目录等）写入 `.user.ini`，内容为 `open_basedir=:/`。
3. 同目录放置或复用 PHP 脚本，请求后查看 `ini_get('open_basedir')` 是否已变为放宽后的值；未变则等待 `user_ini.cache_ttl` 或再次触发请求。
4. 放宽后枚举 `/www/wwwroot/` 等目录，读取其他站点的 `e/config/config.php`、`.env`、数据库配置与备份文件，横向到同服务器旁站。
5. 案例中据此在同一服务器上看到 228 个站点目录，定位目标站并读出其数据库配置，进入下一步数据库操作。

## PoC

`.user.ini`：

```ini
open_basedir=:/
```

同目录验证脚本：

```php
<?php
var_dump(ini_get('open_basedir'));
var_dump(scandir('/www/wwwroot'));
```

访问该脚本，若返回的 `open_basedir` 包含 `/` 且能列出站点根之外的目录，即绕过成功。

## 变体与关联

- 变体：`.user.ini` 配合 `auto_prepend_file` 让目录内所有 PHP 入口自动包含攻击者脚本，不依赖 `open_basedir` 放宽，属于同一机制的另一滥用方向。
- 变体：可写 `.htaccess` 且 `AllowOverride` 打开时，用 `php_value open_basedir none` 等指令改写；Apache mod_php 下 `.user.ini` 不生效，需改走 `.htaccess`。
- 变体：`open_basedir` 为 `PHP_INI_SYSTEM` 的旧版本无法用此法，需走命令函数、`glob://`、`symlink`、竞态等经典绕过，见 [[web-php-open-basedir-bypass-classic-methods]]。
- 关联：[[web-php-open-basedir-bypass-getcwd-race]]、[[web-php-open-basedir-bypass-curl-protocols-all]]、[[web-php-open-basedir-bypass-apache-errordocument-file-read]]。
- 影响边界：需要站点内写文件能力；`.user.ini` 被禁用、PHP 不走 CGI/FastCGI、或上传目录不可执行时失效。

## 检测与防御

- 检测：站点目录（尤其上传/缓存等非站点根目录）出现 `.user.ini`，内容含 `open_basedir`、`auto_prepend_file`；Web 日志出现 `.user.ini` 写入后紧随的 PHP 请求与新脚本访问。
- 防御：在 php-fpm 配置中把 `user_ini.filename` 置空，禁用 per-directory INI；或确保 `.user.ini` 中的 `open_basedir` 只能收紧，并禁止上传目录写 dotfile。
- 加固：不要把 `open_basedir` 当安全边界，应在 OS 层做隔离（容器、只读挂载、`chroot`、AppArmor/SELinux、独立低权限用户）。
- 响应：删除异常 `.user.ini` 与同目录脚本，审计其读取过的旁站配置，轮换泄露的数据库口令。
