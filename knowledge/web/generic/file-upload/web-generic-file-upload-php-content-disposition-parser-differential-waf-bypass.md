---
id: web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass
title: PHP rfc1867 Content-Disposition 解析差异：无引号 filename 遇 ; 截断、重复 filename 后值覆盖、引号内反斜杠被吞
type: scenario
domain: web
path: web/generic/file-upload
technique: php-rfc1867-content-disposition-parser-differential
aliases:
- filename 分号截断
- filename=info.php;.txt;
- PHP 双写 filename
- 重复 filename 后值覆盖
- Content-Disposition 引号反斜杠
- PHP multipart 解析差异
tags:
- web
- file-upload
- waf-bypass
- php
- multipart
- parser-differential
- content-disposition
- semicolon
- filename-parsing
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V817
  verified_at: '2026-11-15T14:04:39+08:00'
  notes: 已对照原文核对：分号分词（不加引号时 filename=info.php;.txt;→info.php、必须不加引号）、重复 filename 后值覆盖、php_ap_getword 引号内 \+quote 被吞、name 首字符 ] 触发 skip_upload 均与原文及 getword 代码一致；引号反斜杠子项原文仅以截图演示且卡片已标注低置信度；原文测试环境 PHP 7.3.4+nginx 1.20.1 未声明受影响区间，未设 affected_versions；图片外链未落盘无法逐图核对，未针对具体 WAF 打通；dedup 判 new（与 ASPX 重复 filename 卡、雷池解析差异卡不同链成立），dup-scan 无涉及 pair
---

## 一句话结论

PHP 的 `rfc1867_post_handler` 解析 `Content-Disposition` 时先按 `;` 分词、再按 `=` 拆键值，同名键后值覆盖前值，且引号内 `\` 紧邻引号时按转义对被吞掉。据此构造**不加引号**的 `filename=shell.php;.jpg;`、重复 `filename=`、或引号内反斜杠，可让 WAF 得到与 PHP 不同的文件名（WAF 见 `.jpg`/首值，PHP 取 `.php`/末值），绕过按 filename 的后缀检测。

## 原理

- 解析流程：`rfc1867_post_handler` 对 `Content-Disposition` 头循环执行 `getword(..., ';')` 按分号切段，每段再按 `=` 拆键值；引号内的分号不切分。因此不加引号的 `filename=info.php;.txt;` 第一段就是 `filename=info.php`，PHP 取到的 filename 是 `info.php`，`.txt;` 是后续被忽略的段。
- 必须**不加引号**：`filename="info.php;.txt;"` 时 `;` 位于引号内不切分，PHP 得到的不是 `info.php`，截断失效。
- 重复 filename：同一 part 内（或在多条 `Content-Disposition` 头里）出现多个 `filename=` 时，解析按出现顺序执行，后出现的同名值覆盖前面的值，`$_FILES['name']` 最终为最后一个 filename。WAF 若取第一个值（常见实现），会放行 `.txt` 首值，而 PHP 落盘末值 `.php`。
- 引号内反斜杠：`php_ap_getword` 在引号内扫描时，遇到 `\` 且下一字符是当前引号就 `pos += 2` 成对跳过——即 `\"` 被当作转义引号而不是闭合引号，反斜杠本身不进入解析结果，且改变了引号的闭合位置。在 filename 末尾紧邻引号处放 `\`，可让 PHP 对值的边界判定与 WAF 的常规 quoted-string 解析不一致（具体落盘名依赖上下文，文档以截图演示该行为，未在正文给出字符串结果）。
- 解析探测：`name` 属性出现未配对 `]`（尤其首字符为 `]`）时，源码把 `skip_upload` 置 1，整个文件 part 被忽略。可用于确认请求进入的是 PHP 文件解析分支，或制造「WAF 检查的 part 与 PHP 实际处理的 part 不同」的差异；单独不构成上传利用。
- 差异本质：WAF 的 multipart 解析器（正则或简化状态机）与 PHP 的 `getword` 状态机对分号、引号、反斜杠、重复键的容错不同；不同实现可能取首值、取末值或直接报错，实战需两种顺序都试。

## 触发条件

- 上传点为 PHP，前置 WAF 仅按 filename 做后缀/内容判定。
- WAF 对 `Content-Disposition` 的分词与 PHP 不同（按原始串最后一个点判后缀、或取首值等）。
- 攻击者可直接构造原始 multipart 报文（不经浏览器表单编码）。
- 上传目录 Web 可访问且解析 `.php`。

## 利用步骤

1. 正常上传 `shell.php`，确认被 WAF 拦截。
2. 分号截断：改成不加引号的 `filename=shell.php;.jpg;` 发送，观察是否放行且 PHP 落盘 `shell.php`。
3. 重复键：同一头内写 `filename=shell.txt; filename=shell.php`，或写两条 `Content-Disposition`（`.txt` 在前、`.php` 在后），观察 PHP 是否以最后一个值落盘。
4. 引号反斜杠：在 filename 值的引号边界加 `\`（如 `filename="shell.php\"`），对比 WAF 放行与 PHP 落盘行为，按目标环境调整。
5. 落盘确认后访问 webshell 验证执行；若内容层被拦，再叠加填充/编码等内容绕过。

## PoC

```http
POST /upload.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename=shell.php;.jpg;
Content-Type: image/jpeg

<?php echo "ok"; ?>
------X--
```

- 分号变体：PHP 7.3.4 下 `$_FILES['file']['name']` 为 `shell.php`（分号后的 `.jpg;` 被丢弃）。
- 重复键变体：`Content-Disposition: form-data; name="file"; filename=shell.txt; filename=shell.php`，PHP 取最后的 `shell.php`。
- 引号反斜杠变体：`filename="shell.php\"`，具体行为以目标环境实测为准（该子项置信度较低）。

文档在 PHP 7.3.4 + nginx 1.20.1 下验证了解析结果，未针对具体 WAF 产品打通。

## 变体与关联

- 变体：`filename=shell.php;.png;`；一条头内重复 `filename=`；两条 `Content-Disposition`；顺序对调（WAF 取末值时把安全值放后）。
- 与 [[web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass]] 对比：该卡在 IIS/ASP.NET 后端用重复 filename 让 WAF 取 `.txt`、后端落 `.aspx`；本卡是 PHP rfc1867 的分号分词/末值覆盖机制，还包含分号截断与引号反斜杠两类不同构造，报文与环境不同。
- 与 [[web-generic-file-upload-safeline-multipart-filename-parser-differential]] 对比：该卡是雷池 3.13.2 下 `filename=="x.php"`、引号前空格、重复 file part 三种构造；本卡构造不同（分号/重复 filename/反斜杠），且不依赖特定 WAF 产品。
- 关联 [[web-php-variable-name-normalization-waf-bypass]]（同为 PHP 解析器与 WAF 语义分叉）；同文另两张：[[web-generic-file-upload-php-multipart-filename-separator-truncation-waf-bypass]]、[[web-generic-file-upload-php-multipart-filename-null-byte-truncation-waf-bypass]]。

## 检测与防御

- 后端：不信任客户端 filename；严格解析 `Content-Disposition`（拒绝未加引号的值、重复 filename、转义引号）；落盘用随机名 + 白名单后缀。
- WAF：按 RFC 严格解析 multipart，对分号/引号/重复键与 PHP 同语义归一化后再判后缀；对重复 filename、畸形引号直接拒绝。
- 检测：同一 part 出现多个 filename、filename 含分号/反斜杠/不配对引号、`name` 含未配对 `]`、header 显示 `.jpg`/`.txt` 而落盘为 `.php`。
