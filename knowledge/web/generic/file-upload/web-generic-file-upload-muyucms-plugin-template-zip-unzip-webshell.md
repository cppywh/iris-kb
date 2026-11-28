---
id: web-generic-file-upload-muyucms-plugin-template-zip-unzip-webshell
title: MuYuCMS 后台插件与模板管理 ZIP 上传：解压后不检测包内文件，ss.php 落到 addons 与 template 目录直接执行
type: scenario
domain: web
path: web/generic/file-upload
technique: muyucms-addon-template-zip-extract-no-content-check
aliases:
- MuYuCMS 插件上传 getshell
- 木鱼CMS 模板上传 getshell
- 上传插件 zip 解压
- addons ss.php
- template home_temp ss.php
tags:
- php
- cms
- muyucms
- file-upload
- zip
- webshell
- authenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T09:59:58+08:00'
  notes: 已对照原文核对：图14-16插件上传ZIP解压落/addons/ss.php并phpinfo执行、图17-19模板上传ZIP落/template/home_temp/ss.php并执行，卡描述与图一致。原文未给版本，未设versions。dedup top候选为其他CMS安装包校验类卡，非同链；dup-scan无本卡pair。未执行PoC。
---

## 一句话结论

MuYuCMS 后台的插件管理与模板管理都接受 ZIP 包并在服务端解压，但只把压缩包当作「插件/模板安装包」处理，没有对解压出来的文件做扩展名或内容检测；把 `ss.php` 打进 ZIP 上传后，文件分别落到 Web 可访问的 `addons/` 与 `template/home_temp/` 目录，访问即执行（原文两处都用 phpinfo 验证成功）。

## 原理

- **两个入口**：后台「插件管理 → 插件列表 → 上传插件」与「模板管理 → 模板列表 → 上传模板」都提供 ZIP 上传安装功能。插件包解压后的内容进入站点 `addons/` 目录（原文得到 `/addons/ss.php`），模板包解压后进入模板目录（原文得到 `/template/home_temp/ss.php`）。
- **缺陷点**：安装器把 ZIP 内所有条目按包结构解压落盘，没有对条目扩展名、文件内容、路径做白名单或扫描；ZIP 里夹带的 PHP 文件与「合法插件/模板文件」没有区别，解压完成即出现在 Web 目录。
- **为什么能执行**：`addons/`、`template/` 位于站点根下且由 Web 服务器按后缀交给 PHP 解析，`.php` 文件被直接请求就执行；原文用 `<?php phpinfo();?>` 分别访问 `/addons/ss.php` 与 `/template/home_temp/ss.php`，均返回 PHP 版本页面。
- **与「只校验标记文件」类安装器的区别**：这里没有观察到 info.php/header.php 之类的包结构校验，也没有「目录已安装」去重；攻击面是「后台安装功能默认信任 ZIP 内全部内容」本身。
- **影响**：后台会话到手后无需寻找上传绕过技巧，直接通过正常安装功能获得 WebShell；模板上传还会覆盖模板目录，可进一步写入恶意模板内容。

## 触发条件

- 已登录 MuYuCMS 后台并具备插件管理或模板管理权限。
- 后台启用 ZIP 上传安装功能，`addons/`、`template/` 目录对 Web 进程可写。
- 两个目录位于 Web 根下且允许 PHP 解析（默认部署即如此）。
- 能构造符合安装器预期的 ZIP 结构（原文直接把 `ss.php` 打包上传即可落地）。

## 利用步骤

1. 本地写一个最小 WebShell 或探针文件 `ss.php`（如 `<?php phpinfo();?>`）。
2. 按目标安装器的预期结构打包：插件包直接把 `ss.php` 放入 ZIP（必要时带插件声明文件），模板包按模板目录结构打包；原文插件与模板两处均以「写个 ss.php 打包成 zip 上传」完成。
3. 后台「插件管理 → 上传插件」上传 ZIP，等待解压完成；访问 `/addons/ss.php` 验证执行。
4. 后台「模板管理 → 上传模板」上传另一份 ZIP，解压后访问 `/template/home_temp/ss.php` 验证执行。
5. 将探针替换为功能完整的 WebShell 或直接基于已执行环境横向。

## PoC

```bash
# 打包
zip ss.zip ss.php
# ss.php 内容：<?php phpinfo(); ?>
```

```http
POST /admin.php/plugin/upload.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<admin session>; muyu_checkacc re=<value>
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="ss.zip"
Content-Type: application/zip

<ss.zip 内容>
------X--
```

```text
上传并解压后访问：
http://target/addons/ss.php
http://target/template/home_temp/ss.php
```

实际上传路由与字段名以目标后台页面抓包为准；模板包的目录层级需符合安装器预期，原文两处均落地成功。

## 变体与关联

- 插件包与模板包是两套独立解压逻辑，任一处可用即可；插件目录通常不在前台模板路径中，更隐蔽。
- 若安装器要求包内存在声明文件（info.php/header.php/config），可用官方包为基础塞入 PHP 文件再上传，见同类卡片。
- 同类「后台安装包解压落 WebShell」：[[web-generic-file-upload-cms-addon-info-php-zip-installer-rce]]（只校验 info.php 存在）、[[web-generic-file-upload-emlog-template-zip-header-php-rce]]（模板包 header.php 校验）、[[web-generic-file-upload-pluck-cve-2022-26965-theme-zip-info-php-rce]]、[[web-generic-file-upload-thinkphp-admin-upload-unzip-webshell]]（上传与解压分离）。
- 与 [[web-generic-file-upload-zip-slip-webshell-write]] 组合：若条目名可带 `../`，还能把文件解压到 Web 根之外。

## 检测与防御

- **服务端**：解压前校验 ZIP 条目名（拒绝 `..`、绝对路径、软链接）与条目扩展名白名单；解压到隔离目录后逐文件校验，只把声明过的插件/模板文件搬入目标目录。
- **加固**：`addons/`、`template/` 禁止 PHP 解析或仅允许官方清单内的文件；安装包要求签名；后台安装功能加二次确认与审计。
- **检测**：监控 `addons/`、`template/` 下新增 `.php` 文件及随后的首次访问请求；审计上传 ZIP 内出现 PHP 条目的事件；对照安装日志与 Web 访问日志的时间相关性。
- **响应**：发现异常脚本立即隔离并检查同会话的其他后台操作（模板修改、文件删除、数据库操作）；轮换管理员凭据。
