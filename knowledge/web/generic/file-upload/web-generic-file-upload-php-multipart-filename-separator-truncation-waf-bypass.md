---
id: web-generic-file-upload-php-multipart-filename-separator-truncation-waf-bypass
title: PHP 上传 multipart filename 按最后一个 / 或 \ 取末段（前向截断）：WAF 后缀判定与实际落盘名不一致
type: scenario
domain: web
path: web/generic/file-upload
technique: php-rfc1867-filename-separator-truncation
aliases:
- PHP filename 前向截断
- filename 含斜杠取末段
- info.txt/info.php
- php_ap_basename
- multipart filename 反斜杠截断
- IE fakepath 文件名截断
- PHP 上传解析差异
tags:
- web
- file-upload
- waf-bypass
- php
- multipart
- parser-differential
- filename-parsing
- extension-bypass
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V817
  verified_at: '2026-11-15T14:04:35+08:00'
  notes: 已对照原文核对：php_ap_basename 的 strrchr('\')/strrchr('/') 取末段逻辑、IE 全路径注释、info.txt/info.php→info.php 均与原文及 php-src 片段一致；原文测试环境 PHP 7.3.4+nginx 1.20.1 仅为环境版本，未声明受影响区间，未设 affected_versions；尾斜杠致 filename[0]=='\0' 上传失败属源码推导边界，卡片已注明需实测；原文图片为外链未落盘无法逐图核对，未针对具体 WAF 打通；dedup 判 new（自比对除外），dup-scan 无涉及 pair
---

## 一句话结论

PHP 的 multipart 解析在填充 `$_FILES[...]['name']` 前会调用 `php_ap_basename()`，以文件名中最后一个 `/` 或 `\` 为界只保留其后段：`filename="info.txt/info.php"` 在 PHP 侧变成 `info.php`。当前置 WAF 直接对原始 filename 取扩展名/做白名单判断（按第一个点取后缀、只做 contains 匹配、或只看路径前缀）时，两边看到的名字不同，可让 WAF 放行一个最终以 `.php` 落盘的文件。

## 原理

- PHP 的 multipart 入口是 `main/rfc1867.c` 的 `rfc1867_post_handler`（`SAPI_POST_HANDLER_FUNC`）。解析出 `Content-Disposition` 的 `filename` 后，会先调用 `php_ap_basename()` 处理客户端文件名，再写入 `$_FILES`。
- `php_ap_basename()` 用 `strrchr(path, '\\')` 与 `strrchr(path, '/')` 分别找最后一个反斜杠与斜杠，取两者中更靠后的分隔符，返回其后的指针，即「最后一个路径分隔符之后的末段」。源码注释说明该行为源于兼容 IE 上传时发送本地全路径（如 `C:\Users\x\pic.jpg`），因此对**所有平台**都启用，不是仅 Windows。
- 关键点：这不是「清理路径穿越」式的规范化，而是直接**丢弃分隔符之前的全部内容**，最终名字完全由末段决定。`info.txt/info.php` → `info.php`；`C:\fakepath\shell.php` → `shell.php`；`a.jpg\b\c.php` → `c.php`。
- 与 WAF 的差异：WAF 通常拿到原始 header 字符串或自行解析出的 filename，常见浅层判法包括未锚定正则取第一个扩展名（`\.([a-z0-9]+)`）、`contains(".txt")`/`contains(".jpg")` 白名单、只看开头路径段等。对这类实现，前缀 `info.txt/` 让它看到「无害的 .txt」，而 PHP 落盘 `info.php`。若 WAF 同样按 basename 加最后一个点判定，则差异消失。
- 边界：`filename` 以 `/` 或 `\` 结尾（如 `shell.php/`）时，`php_ap_basename()` 返回空串，源码后续 `filename[0] == '\0'` 检查会把该上传标记为失败（`UPLOAD_ERROR_D`）。因此 PHP 场景不能用 Java 后端常见的「尾斜杠规范化后按 .jsp 落盘」思路，构造必须保证末段非空。该边界由源码推导，需按目标版本实测确认。

## 触发条件

- 上传点为 PHP（rfc1867 解析，结果进入 `$_FILES`），后端把客户端文件名（或其后缀）用于落盘/命名。
- 前置 WAF/过滤器按原始 filename 判后缀，且其扩展名提取方式与 PHP 的「最后分隔符后取末段」不一致（按第一个点、按 contains、按前缀等）。
- 上传目录 Web 可访问且解析 `.php`；攻击者可直接修改 multipart 报文中的 filename。

## 利用步骤

1. 先做探测：分别用 `filename="a.txt/a.php"` 与 `filename="a.txt\a.php"` 上传，结合接口回显、`$_FILES` 打印或落盘结果确认 PHP 侧实际保存名（应为 `a.php`）。
2. 识别 WAF 判法：正常 `a.php` 被拦；改为 `a.txt/a.php` 若放行，说明 WAF 的扩展名/白名单判定与 PHP 分叉（WAF 看到的是 `.txt` 前缀或第一个扩展名）。
3. 上传 `image.jpg/shell.php`（或 `image.jpg\shell.php`），`Content-Type` 冒充图片，正文放最小 webshell。
4. 确认 WAF 放行且文件以 `shell.php` 落盘，访问验证执行；若内容层仍被拦，再叠加填充/编码等内容绕过。

## PoC

```http
POST /upload.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="image.txt/shell.php"
Content-Type: image/jpeg

<?php echo "ok"; ?>
------X--
```

PHP 7.3.4 下 `$_FILES['file']['name']` 为 `shell.php`。WAF 是否放行取决于其是否按第一个扩展名/前缀判断；文档只在 PHP 侧验证了解析结果，未针对具体 WAF 产品打通。

## 变体与关联

- 分隔符变体：`\` 与 `/` 等价；多级 `a/b/c.php`；IE fakepath `C:\fakepath\x.php`。
- 与 [[web-generic-file-upload-filename-trailing-slash-waf-extension-bypass]] 方向相反：该卡是 Java 后端规范化时丢弃尾斜杠、按 `.jsp` 落盘；PHP 是丢弃分隔符之前的段，且文件名以分隔符结尾时因末段为空导致上传失败。
- 同文其他构造：[[web-generic-file-upload-php-multipart-filename-null-byte-truncation-waf-bypass]]、[[web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass]]；WAF 与后端解析差异家族还有 [[web-generic-file-upload-safeline-multipart-filename-parser-differential]]。
- 边界：WAF 若与 PHP 一样按最后分隔符取末段并检查最后一个点，则不成立；后端使用随机名 + 白名单映射时也不成立。

## 检测与防御

- 后端：不要直接用客户端 filename 落盘；用服务端随机名 + 白名单后缀；保存前按运行时真实解析结果取 basename 再校验，拒绝含 `/`、`\` 或盘符的文件名。
- WAF：与 PHP 同语义解析 multipart，按 `php_ap_basename()` 等价的末段规则取文件名后再判后缀/内容；无法规范化时直接拒绝含分隔符的 filename。
- 检测：filename 含 `/`、`\` 或 Windows 盘符；header 显示无害后缀但落盘为脚本后缀；上传目录新增 `.php` 文件。
