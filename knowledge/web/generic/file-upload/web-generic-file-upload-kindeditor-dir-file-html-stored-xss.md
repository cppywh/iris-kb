---
id: web-generic-file-upload-kindeditor-dir-file-html-stored-xss
title: KindEditor upload_json.php 的 dir=file 上传点放行 HTML：同源落盘导致存储型 XSS
type: scenario
domain: web
path: web/generic/file-upload
technique: editor-upload-html-stored-xss
aliases:
- KindEditor 上传 HTML
- upload_json.php dir=file
- 富文本编辑器文件上传 XSS
- imgFile 字段上传
tags:
- php
- kindeditor
- file-upload
- xss
- stored-xss
- editor
- mkcms
cve: []
severity: medium
confidence: low
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:13:36+08:00'
  notes: 已对照原文与图01-06核对：/editor/php/upload_json.php?dir=file、字段 imgFile、可上传 html 形成存储 XSS 与原文 0x05 一致。原文仅有提交表单与一句结论，无上传成功响应与执行截图，卡片已标 confidence low 并注明需实测，保留。dedup 除自身外均 related/new，与通用 html 上传卡非同链。原文未标注版本，未设置 affected_versions。
---

## 一句话结论

mkcms 集成的 KindEditor 上传接口 `/editor/php/upload_json.php?dir=file` 对「文件」类型未限制掉 HTML，攻击者可匿名向该接口上传内容为脚本的 `.html` 文件，文件落在站点同源静态目录，诱导管理员或受害者访问该 URL 即按 HTML 解析执行脚本，形成存储型 XSS。

## 原理

- **编辑器上传点独立鉴权薄弱**：KindEditor 的 PHP 上传脚本 `upload_json.php` 按 `dir` 参数选择类型目录（`image`/`flash`/`media`/`file`），表单字段为 `imgFile`。`dir=file` 面向文档附件，其扩展名白名单若包含 `html`/`htm` 或按版本未严格校验，就允许上传浏览器可渲染的网页文件。
- **同源托管放大危害**：上传结果返回 JSON 中的 URL 指向站点自身静态目录（与业务同源），服务端按扩展名返回 `text/html` 或未加 `nosniff` 时浏览器直接解析，文件里的 `<script>` 在站点源下执行，可读取同源页面数据、以受害者身份发请求。
- **为什么成立**：应用把「附件/文档」当作无害内容，但浏览器对 `.html` 的语义就是可执行文档；上传目录与业务同源且无 `Content-Disposition: attachment` 隔离，白名单放行 HTML 等于给攻击者一个任意脚本投放点。

## 触发条件

- 站点暴露 KindEditor 的 `/editor/php/upload_json.php`，且 `dir=file` 上传动作对匿名用户开放（未登录即可提交）。
- 该实例的 file 扩展名白名单包含 `html`/`htm`（或未做扩展名校验）。
- 上传目录可被 Web 直接访问，且服务器对 `.html` 返回可渲染的 `text/html`。
- 需要管理员或受害者点击/访问上传后的同源 URL（存储型 XSS 的常规触发条件）。

## 利用步骤

1. 探测目标是否存在正文编辑器对应的 KindEditor 目录，如 `/editor/php/upload_json.php`；构造 multipart 表单，字段名 `imgFile`，`action` 指向 `upload_json.php?dir=file`。
2. 上传内容为脚本的 `.html` 文件；若返回 JSON 的 `error` 为 0 并给出 URL，即上传成功。
3. 访问返回的同源 URL，确认页面按 HTML 渲染并执行脚本。
4. 将该 URL 投递给管理员（如站内留言、客服、邮件），脚本在后台/前台同源上下文执行，可进一步结合后台功能扩大影响。

## PoC

上传表单（最小化）：

```http
POST /editor/php/upload_json.php?dir=file HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="imgFile"; filename="xss.html"
Content-Type: text/html

<script>alert(document.domain)</script>
------X--
```

成功时返回类似 `{"error":0,"url":"/editor/attached/file/xxxx.html"}`，访问该 URL 触发脚本。

注意：原文未给出上传成功响应或访问执行截图，上述响应字段为 KindEditor 常见格式；目标实例是否放行 HTML、返回路径与 MIME 需实测确认。

## 变体与关联

- 同类「富文本编辑器自带上传点白名单含浏览器可渲染类型」：[[web-generic-file-upload-ueditor-default-whitelist-xml-xss]]（UEditor 默认白名单含 `.xml`）。
- 上传校验黑名单漏掉 html 家族：[[web-generic-file-upload-upload-blacklist-miss-html-family-stored-xss]]；完全无扩展名校验：[[web-generic-file-upload-maku-lowcode-no-extension-html-xss]]。
- 若 file 类型不放行 HTML，可退而测试 `image`/`media` 目录的解析差异、双扩展名、`.svg` 内嵌脚本等变体。

## 检测与防御

- **收紧白名单**：`dir=file` 只允许业务必需的文档类型，移除 `html`/`htm`/`svg`/`xml` 等浏览器可渲染类型；上传文件重命名为无扩展名或随机名。
- **隔离与响应头**：上传目录置于独立域名/CDN，或统一返回 `Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`；上传接口增加登录与权限校验。
- **检测**：上传目录出现 `.html` 等非常规附件、同一来源对 `upload_json.php` 的批量提交、刚上传文件被直接浏览的访问日志。
