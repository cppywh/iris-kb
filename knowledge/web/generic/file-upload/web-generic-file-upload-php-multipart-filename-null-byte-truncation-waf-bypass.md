---
id: web-generic-file-upload-php-multipart-filename-null-byte-truncation-waf-bypass
title: PHP rfc1867 multipart filename 空字节截断：PHP 落盘 shell.php，WAF 可能仍看到 .jpg 尾缀
type: scenario
domain: web
path: web/generic/file-upload
technique: php-rfc1867-filename-null-byte-truncation
aliases:
- PHP 空字节截断上传
- filename 00 截断
- multipart filename \x00
- rfc1867 null byte
- shell.php%00.jpg
tags:
- web
- file-upload
- waf-bypass
- php
- multipart
- parser-differential
- null-byte
- filename-parsing
- extension-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V817
  verified_at: '2026-11-15T14:04:37+08:00'
  notes: 已对照原文核对：header 仅内存拷贝、filename 用 strlen 在 \0 处截断、$_POST 变量名同样截断而值不受影响、filename 首字节 NUL 触发 UPLOAD_ERROR_D 失败，均与原文一致；必须发送原始 NUL 字节的说明正确（multipart 头部值不做 URL 解码为通用事实）；原文测试环境 PHP 7.3.4 仅为环境版本未声明受影响区间，未设 affected_versions；原文图片外链未落盘无法逐图核对，未针对具体 WAF 打通；dedup 判 new，dup-scan 无涉及 pair
---

## 一句话结论

PHP 的 rfc1867 解析把 multipart 头部值按 C 字符串处理：解析 `filename` 时用 `strlen()` 取长度，遇到 NUL（`\x00`）即截止，之后的内容被丢弃。因此 `filename="shell.php\x00.jpg"` 在 `$_FILES` 中变成 `shell.php`，后端按 `.php` 落盘；而按字节长度处理的 WAF 看到的尾部是 `.jpg`（或含 NUL 的异常串），可能放行。

## 原理

- rfc1867 读 multipart header 时只做内存拷贝，NUL 字节原样进入缓冲区；随后解析 `filename` 时用 `strlen()` 计算长度，`strlen` 在第一个 `\0` 处返回，NUL 之后的内容不再计入。PHP 侧拿到的文件名因此在 NUL 处被截短。
- multipart 头部值不做 URL 解码，构造时必须发送**原始 NUL 字节**（Burp 十六进制编辑或脚本拼包）；字面文本 `%00` 不会被 PHP 当作 NUL。
- 与 WAF 的差异：PHP 截断后得到 `shell.php`；WAF 若在二进制安全的缓冲区上做正则（如 `\.jpg$` 仍能匹配 NUL 之后的 `.jpg`）或做 `endsWith(".jpg")`，看到的是「安全后缀」；WAF 若同样按 C 字符串截断则看到 `.php` 会拦；WAF 若直接拒绝 NUL 字节也会拦。差异是否存在取决于 WAF 的字符串处理方式。
- 边界一：`filename` 首字节即 NUL 时，源码检查 `filename[0] == '\0'` 会直接把上传标记为失败（`UPLOAD_ERROR_D`）。这可用于确认请求确实进入了 PHP 的 rfc1867 文件解析分支，也说明 NUL 前必须有可见字符。
- 边界二：同一「C 字符串」机制也会让 `$_POST` 的**变量名**在 NUL 处截断（值按长度处理、不受影响），但该行为已由 [[web-php-variable-name-normalization-waf-bypass]] 覆盖；本卡只讨论 multipart filename。
- 版本注意：该截断行为在 PHP 7.3.4 实测；不同 PHP 版本或前置中间件是否保留/截断 NUL 需按目标环境验证。

## 触发条件

- 上传点为 PHP（`$_FILES`），后端用客户端文件名（或其派生名）落盘。
- 前置 WAF/过滤器对 filename 的处理与 PHP 不一致（字节安全后缀匹配、endsWith 等），且不拒绝 NUL 字节。
- 攻击者可发送含原始 NUL 的报文（直接拼包，不经浏览器表单）。
- 上传目录 Web 可访问且解析 `.php`。

## 利用步骤

1. 在 Burp 的 Hex 视图中把 `filename="probe.php\x00.jpg"` 的 `\x00` 写成字节 0x00，上传后观察回显/`$_FILES` 打印/落盘名是否变为 `probe.php`。
2. 回显不可见时，用 `probe.php\x00.aaa` 与 `probe.php\x00.jpg` 对比落盘/访问结果来确认截断。
3. 确认 WAF 常规拦截 `.php`、而对 `shell.php\x00.jpg` 放行后，上传最小 webshell。
4. 访问落盘的 `shell.php` 验证执行。
5. 若首字节 NUL 导致上传失败，说明 NUL 位置不对，按边界一改在可见前缀之后插入 NUL。

## PoC

```http
POST /upload.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="shell.php<NUL>.jpg"
Content-Type: image/jpeg

<?php echo "ok"; ?>
------X--
```

`<NUL>` 处必须是字节 0x00（Burp Hex 视图中形如 `filename="shell.php\x00.jpg"`）。PHP 7.3.4 下 `$_FILES['file']['name']` 为 `shell.php`；文档未针对具体 WAF 产品实测放行效果。

## 变体与关联

- 变体：`shell.php\x00.jpg` / `shell.php\x00.png`（WAF 看图片后缀）；直接以 NUL 结尾的 `shell.php\x00`；NUL 前加长随机前缀以绕过基于长度或开头的规则。
- 与 [[web-generic-file-upload-null-byte-path-truncation]] 不同：该卡是用户可控的**保存路径参数**在 PHP < 5.3.4 时被文件系统函数的 NUL 处理截断；本卡是 PHP 7.3.4 的 **rfc1867 头部解析**在填充 `$_FILES` 时按 `strlen` 截断，发生在应用代码之前，不经过文件系统 NUL 防护，版本边界不同。
- 与 [[web-php-variable-name-normalization-waf-bypass]] 同源（PHP 按 C 字符串处理名称），但对象是 multipart filename；与 [[web-generic-file-upload-php-multipart-filename-separator-truncation-waf-bypass]]、[[web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass]] 同属 PHP rfc1867 解析差异。
- 边界：WAF 拒绝 NUL、与 PHP 同样在 NUL 处截断、或后端改为随机名 + 白名单后缀时失效。

## 检测与防御

- 后端：拒绝 filename 中含 NUL/控制字符的请求；不使用客户端文件名落盘。
- WAF：按二进制安全方式解析 multipart 头并显式拒绝 NUL，检测原始 body 中的 `\x00`；不要用会在 NUL 处截断的 C 字符串接口取文件名。
- 检测：上传 body 含 NUL 字节；header 显示图片后缀但落盘为脚本后缀；同源请求在上传后出现新 `.php` 文件。
