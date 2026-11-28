---
id: web-generic-file-upload-multi-suffix-php-htaccess-right-strip
title: 多后缀文件名 .php.htaccess 上传：服务端从右剥离后缀后仍保存为 .php 并解析执行
type: scenario
domain: web
path: web/generic/file-upload
technique: multi-suffix-right-strip-php-execution
aliases:
- php.htaccess 上传
- 多后缀绕过
- 后缀剥离绕过
- testUploadImg 上传
- 上传 getshell
- 文件名多后缀
tags:
- file-upload
- extension-bypass
- multi-suffix
- php
- htaccess
- webshell
- blacklist
- content-type
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V723
  verified_at: '2026-11-14T03:26:40+08:00'
  notes: '已对照原文与放大截图核对：filename=1.php+image/png 返回「访问禁止」(Server: Microsoft-IIS/6.0)；filename=.php.htaccess+image/jpeg 内容 <?php echo 1;?> 上传成功，响应 name=tx630fa18d33413.php(Server: Apache/2.4.38 PHP/5.6.40)，访问该 php 返回 1。响应 JSON 已按截图补全；两次响应 Server 头不一致，卡内已标不确定点'
---

## 一句话结论

上传接口对文件名做后缀校验时，直接传 `1.php` 被「访问禁止」拦截；改传多后缀文件名 `.php.htaccess`（内容为 `<?php echo 1;?>`、Content-Type 伪装 image/jpeg）即上传成功，服务端把文件名从右往左逐段剥离后缀、最终以 `.php` 为扩展名保存为 `tx630fa18d33413.php`，访问该文件时 PHP 代码被执行，拿到 webshell。

## 原理

- **校验与保存命名是两套解析**：上传校验只看文件名的某一段后缀（或黑名单/前置防护按最右段或整名匹配），而保存时的命名逻辑会对文件名做「从右依次删除后缀名」的处理，两者对同一个名字的判断不一致，形成解析差异型绕过。
- **原文观察到的服务端行为**：请求 filename 为 `.php.htaccess`，响应 JSON 中的保存名为 `tx630fa18d33413.php`——最右侧的 `.htaccess` 被剥离，中间的 `.php` 保留成了最终扩展名；作者据此总结「服务器会从文件名右方依次删除后缀名」。
- **为什么 `.php` 直接被拒而 `.php.htaccess` 通过**：直接传 `1.php` 时响应是一张「访问禁止」HTML 页（响应头 `Server: Microsoft-IIS/6.0`），说明请求文件名命中了某个后缀拦截规则；换多后缀后最右段变成 `.htaccess`，该匹配不再命中，而保存逻辑又把 `.php` 还原成扩展名落盘。
- **为什么最终能执行**：落盘扩展名是 `.php`，上传接口所在环境为 `Apache/2.4.38` + `PHP/5.6.40`（响应头），上传目录可 Web 访问且允许 PHP 执行；访问 `/tx630fa18d33413.php` 返回 `1`，正是 `<?php echo 1;?>` 的执行结果。
- **不确定点**：原文两次上传响应的 Server 头不同（`Microsoft-IIS/6.0` 与 `Apache/2.4.38 PHP/5.6.40`），可能存在反代/WAF 或双环境，原文未解释；「从右剥离后缀」的确切后端代码也无从核对，卡片按截图可见行为记录，利用前应在目标上复现命名规则。
- **区别于 Apache 多后缀解析**：本例能够执行是因为保存后的文件扩展名就是 `.php`，而不是靠 `mod_mime` 把 `.php.jpg` 当 PHP 解析。

## 触发条件

- 上传接口按文件名后缀做黑名单/白名单或存在按文件名拦截的 WAF，但保存逻辑会对多后缀文件名做剥离/重组，产生与校验不一致的最终扩展名。
- 上传目录位于 Web 根下，服务器把 `.php` 交给 PHP 解释器执行。
- Content-Type 可被客户端伪造（本例传 image/jpeg 即通过）。

## 利用步骤

1. 正常上传一张图片，确认上传接口（本例 `POST /Home/Api/testUploadImg/type/2`，multipart 字段名 `file`）与响应 JSON 结构。
2. 先按常规尝试：filename 传 `1.php`，收到「访问禁止」拦截页，确认存在后缀防护，且普通大小写变体（`Php`、`PHp`）也被作者放弃测试。
3. 改传多后缀文件名 `.php.htaccess`，内容写 `<?php echo 1;?>`，`Content-Type: image/jpeg`。
4. 响应 `{"status":"success","msg":"上传成功!","data":{"status":1,"msg":"上传成功!","name":"tx630fa18d33413.php","type":2,"listIndex":""}}`，说明服务端剥离了 `.htaccess`、保留了 `.php`。
5. 拼接站点根访问 `/tx630fa18d33413.php`，页面回显 `1`，证明 PHP 执行；随后替换为正式一句话/功能型 webshell。

## PoC

```http
POST /Home/Api/testUploadImg/type/2 HTTP/1.1
Host: target
Cookie: PHPSESSID=<会话>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryxxxx

------WebKitFormBoundaryxxxx
Content-Disposition: form-data; name="file"; filename=".php.htaccess"
Content-Type: image/jpeg

<?php echo 1;?>
------WebKitFormBoundaryxxxx--
```

响应中 `data.name` 为 `tx630fa18d33413.php`；请求 `GET /tx630fa18d33413.php` 返回 `1`。

对照请求（被拦截）：filename 换成 `1.php`、Content-Type image/png，返回「访问禁止」HTML 页。

## 变体与关联

- 同思路文件名变体：`x.php.jpg.htaccess`、`x.php.`（尾点）、`x.php;.jpg`（IIS6 分号截断）、`x.php::$DATA`（Windows 备用数据流）——是否奏效取决于目标「剥离/保存」规则，建议用 Burp Intruder 对后缀组合做字典 fuzz。
- 与库内既有卡的区别：`web-generic-file-upload-apache-alternate-php-extension` 利用 phtml/pht/php3 等黑名单漏项；`web-generic-file-upload-blacklist-double-write-bypass` 利用双写 `pphphp`；`web-generic-file-upload-iis6-semicolon-truncation-asp` 利用 IIS6 分号截断解析。本卡的特殊点是「服务端对多后缀名字从右剥离后缀、保存名仍是 `.php`」的命名解析差异，几个入口互不替代。
- 检测思路可推广到任何「上传后按规则重命名」的接口：观察返回的保存名是否暴露了重命名规则，再据此构造文件名。

## 检测与防御

- 服务端生成随机文件名并强制固定扩展名，任何基于用户文件名的后缀剥离/重组都应删除；校验与保存必须使用同一个解析结果。
- 后缀校验用白名单（仅 jpg/png 等），拒绝多点、`.htaccess`、尾点/空格、分号、`::$DATA` 等畸形文件名并告警。
- 上传目录禁止脚本执行（Apache `RemoveHandler`/`php_flag engine off`、Nginx location 拒绝、独立域名/对象存储），文件落盘到非 Web 根。
- 结合 magic bytes/图像解码重编码做内容校验，不能只信任 Content-Type。
- WAF 对 multipart filename 的多后缀形态与已知绕过串做规则补充。
