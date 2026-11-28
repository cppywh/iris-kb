---
id: web-generic-file-upload-ebuycms-weapp-zip-install-htaccess-overwrite
title: EbuyCMS 后台插件 ZIP 安装：递归复制到站点根覆盖防护 .htaccess，解除脚本执行限制后访问包内 shell
type: scenario
domain: web
path: web/generic/file-upload
technique: cms-plugin-zip-install-protective-htaccess-overwrite
aliases:
- EbuyCMS 插件上传 getshell
- weapp 插件 zip 上传
- 覆盖 .htaccess 解除 PHP 执行限制
- recurse_copy 递归复制 getshell
- 易购CMS 后台 getshell
tags:
- php
- cms
- ebuycms
- file-upload
- zip
- htaccess
- webshell
- rce
- plugin-install
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V842
  verified_at: '2026-11-16T03:25:43+08:00'
  notes: 已对照原文与19张图核对；产品名EbuyCMS/易购CMS由后台Logo与目录EbuyCMS-V1.6-UTF8-SP1、Sample配置注释确认；.htaccess拒绝规则、config.php键校验、recurse_copy覆盖逻辑与截图一致；原文未给受影响区间，版本仅分析环境故不填；未实测
---

## 一句话结论

EbuyCMS 后台「上传安装插件」接受创始人角色上传的 ZIP：服务端把包解压到临时目录、检查 `weapp/<插件>/config.php` 存在且为数组后，用 `recurse_copy` 把整个解压目录递归复制到站点根目录。攻击者让 ZIP 带一个顶层 `weapp` 目录，内含一个空的 `.htaccess` 和一个 PHP shell；复制时空 `.htaccess` 覆盖站点根 `weapp/.htaccess`（原本用 mod_rewrite 拒绝 php 等脚本执行），限制被解除，随后访问包内的 `weapp/ssss.php` 即执行任意 PHP。

## 原理

- **入口与权限**：`application/admin/controller/Weapp.php` 的 `upload()`（后台插件安装，路由形如 `/login.php?m=admin&c=Weapp&a=upload`）。要求会话中的管理员 `role_id == -1`（创始人）；首次安装需输入安装密码，与服务端 `tpCache('weapp.weapp_installpwd')` 的 `func_encrypt` 结果比对。
- **上传与校验**：只允许 `zip` 后缀，文件被移动到 `public/upload/tmp/<admin_id>-<dd2char(ymdHis+rand)>.zip`，`ZipArchive::extractTo` 解压到同名目录；随后 `glob(<dir>/weapp/*)` 要求包内存在 `weapp/` 子目录，并检查 `weapp/<插件名>/config.php` 存在、`include` 结果为非空数组；再把它的键（`permission` 除外）与 `data/weapp/Sample/weapp/Sample/config.php` 的键对比，全部存在即通过。该校验只约束「配置文件的键」，不限制包内的其它文件类型与路径。
- **复制到站点根**：`recurse_copy($savePath.$folderName, rtrim(ROOT_PATH, DS))` 逐层读取解压目录并 `@copy` 到站点根；目标文件已存在且可写时 `copy` 直接覆盖。由于 ZIP 顶层目录名为 `weapp`，解压结果的 `weapp/*` 正好复制到站点根已有的 `weapp/` 目录上。
- **覆盖防护 .htaccess**：EbuyCMS 站点根的 `weapp/.htaccess` 默认用 mod_rewrite 拒绝执行脚本：
  ```apache
  <IfModule mod_rewrite.c>
      RewriteCond % !^$
      RewriteRule ^.*\.(php|php3|php4|php5|php7|pht|phtml|asp|aspx|jsp|exe) - [F]
  </IfModule>
  ```
  这个文件是发行包自带的「防护」而非上传目录策略；攻击包的顶层 `weapp/` 中放一个内容为空的 `.htaccess`，复制时会覆盖它，重写拒绝规则消失，同目录的 `ssss.php` 就能被 Apache 交给 PHP 执行。
- **为什么能成功**：校验发生在临时目录（只查 config.php 的键），真正落地是随后的「递归复制整个目录」；校验对象与复制对象不一致，且复制会覆盖已有文件，形成“合法插件外壳 + 任意文件写入 + 防护文件覆盖”的组合。
- **业务特征**：上传/复制完成后页面可能提示「插件不存在」或类似错误，但文件已经写入站点根（原文实测提示失败后访问 `weapp/ssss.php` 仍得到 phpinfo）。

## 触发条件

- EbuyCMS（原文分析环境 EbuyCMS V1.6 UTF-8 SP1；原文未给出完整影响区间，其他版本需自行核对同名控制器与复制逻辑）。
- 攻击者拥有创始人管理员会话（`role_id=-1`）及插件安装密码（若已设置）。
- Web 服务为 Apache 且站点目录启用 `.htaccess`（AllowOverride 允许 FileInfo/Rewrite），PHP 可执行。
- Web 进程对站点根目录有写权限；上传临时目录与站点根在同一文件系统（复制路径可用）。

## 利用步骤

1. 以创始人登录后台；直接抓取并修改后台请求中的 `c=` 控制器为 `Weapp`，访问插件上传页面（后台菜单可能没有入口）。
2. 构造 `weapp.zip`：
   - `weapp/.htaccess`：空文件；
   - `weapp/AAAAAAAA/config.php`：返回与 Sample 配置同键的数组（`code/name/version/min_version/author/description/scene/permission`，值任意）；
   - `weapp/ssss.php`：PHP shell（如 phpinfo 或一句话）。
3. 通过上传接口提交 ZIP（表单字段 `weappfile`），服务端解压、校验并 `recurse_copy` 到站点根。
4. 即使页面提示插件不存在/不符合标准，检查站点根 `weapp/`：`.htaccess` 已被空文件覆盖，`ssss.php` 已落地。
5. 访问 `http://target/weapp/ssss.php`，确认 PHP 执行（原文回显 PHP 7.4.23 phpinfo），后续替换为功能 shell。
6. 清理：删除 `weapp/ssss.php` 与 `weapp/AAAAAAAA`，恢复原始 `.htaccess`，删除临时上传目录。

## PoC

```text
weapp.zip
└── weapp/
    ├── .htaccess          # 空文件，用于覆盖站点根 weapp/.htaccess 的拒绝规则
    ├── AAAAAAAA/
    │   └── config.php     # 键与 Sample 配置一致，满足校验
    └── ssss.php           # shell
```

```php
<?php
// weapp/AAAAAAAA/config.php
return array(
    'code'        => 'sss',
    'name'        => 'ssss',
    'version'     => 'stat',
    'min_version' => 'scandir',
    'author'      => 'juj',
    'description' => 'ssss',
    'scene'       => 'ssss',
    'permission'  => array(),
);
```

```text
POST /login.php?m=admin&c=Weapp&a=upload HTTP/1.1
Host: target
Cookie: <创始人管理员会话>
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="weappfile"; filename="weapp.zip"
Content-Type: application/zip

<zip 字节>
------x--
```

## 变体与关联

- 同族 CMS 插件/模块 ZIP 安装漏洞：包内标记文件（`info.php`、`module.xml`）只做存在性/字段校验，通过后整包解压到 Web 目录（见关联卡）；本例新增的关键点是「复制覆盖发行包自带的防护 .htaccess」。
- 若目标 `weapp/` 没有防护 .htaccess，包内直接放 PHP shell 即可；若 .htaccess 被覆盖失败（不可写），可尝试改防护文件名、利用 SetHandler 覆盖或换其它可写目录。
- 变体：把 shell 换成 `.user.ini`/`php.ini` 等配置覆盖，或在 `.htaccess` 中写入 `SetHandler`/`AddType` 让非 PHP 后缀执行。
- 关联：[[web-generic-file-upload-cms-addon-info-php-zip-installer-rce]]（info.php 校验型模板/模块安装）、[[web-generic-file-upload-import-extract-before-validate-cache-webshell]]（先解压后校验、失败仍留文件）、[[web-generic-file-upload-htaccess-handler-override]]（上传 .htaccess 让图片后缀执行）、[[web-php-rce-cms-template-mb-newline-inject-htaccess-sethandler-getshell]]（后台写根 .htaccess 注入 SetHandler）。

## 检测与防御

- 检测：后台插件安装接口上传 ZIP 后站点根出现新目录/`.htaccess` 内容为空或被改写、出现新脚本文件；`Weapp::upload` 调用后紧接对 `/weapp/*.php` 的访问；`recurse_copy`/`ZipArchive::extractTo` 的异常调用记录；`.htaccess` 文件内容变化告警。
- 修复：插件包安装改为白名单文件（只允许指定扩展名与目录结构），禁止包内 `.htaccess`、`.user.ini`、脚本文件；复制时禁止覆盖站点已有配置文件；校验与落地使用同一份解压结果且只复制白名单条目。
- 加固：插件安装功能仅对可信管理员开放并记录审计；站点根与插件目录的防护规则放在 Apache 主配置（不依赖可被覆盖的 .htaccess）；Web 进程对站点根最小写权限；安装完成后删除临时目录。
