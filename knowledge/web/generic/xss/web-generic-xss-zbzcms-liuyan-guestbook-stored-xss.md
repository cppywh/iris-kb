---
id: web-generic-xss-zbzcms-liuyan-guestbook-stored-xss
title: ZBZCMS 前台留言接口 ajax.php?run=liuyan 未过滤 neirong：<script> 直插 info 表并在后台 liuyan.php 渲染成存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: zbzcms-guestbook-stored-xss-admin
aliases:
- ZBZCMS 存储型 XSS
- ZBZCMS 留言板 XSS
- ajax.php run=liuyan
- 后台 liuyan.php 弹窗
tags:
- php
- cms
- zbzcms
- xss
- stored-xss
- unauth
- admin
cve: []
severity: medium
confidence: high
status: draft
created: '2026-11-16'
updated: '2026-11-16'
---

## 一句话结论

ZBZCMS 的前台留言接口 `/cms/common/php/ajax.php?run=liuyan` 无需登录即可写入留言：`diaoyongbiaoqian`、`neirong` 等 POST 参数被原样拼进 `$post['neirong']` 后 `insert` 进 `info` 表，未做 HTML 转义；后台留言管理页 `/cms/admin/liuyan.php` 直接输出该内容，`neirong=<script>alert("what the hack")</script>` 在管理员浏览器中执行，形成存储型 XSS，可用于窃取后台会话或借管理员身份操作。

## 原理

- **入口**：`if($run=='liuyan')` 分支（`/cms/common/php/ajax.php`）接收 POST `diaoyongbiaoqian`（客户留言标记）、`neirong`（留言内容）、`leixing`（IP/类型）等，`$post['neirong']` 由 `neirong` 直接赋值，遍历 `$_POST` 用 `<br/>` 拼接各字段，并追加 `来源网页`（由 `HTTP_HOST`/`REQUEST_URI` 拼出）。
- **无过滤**：不做 `htmlspecialchars`、标签白名单或长度截断，`<script>` 原样进入 `$post`，再经 `insert('info',$post)` 落库；接口无鉴权/验证码，前台匿名可达。
- **存储与触发**：留言存入 `info` 表，后台留言列表 `/cms/admin/liuyan.php` 把记录内容直接 echo 到 HTML；浏览器解析到 `<script>` 即执行，属于典型「前台写、后台读」的存储型 XSS。
- **危害**：脚本在管理员会话中执行，可读取/外带 Cookie（若未 HttpOnly）、以管理员身份调用后台接口（加管理员、改模板、写文件等），与同 CMS 的未授权后台接口组合可扩大为完整接管。
- **边界**：若后台输出做了转义或 CSP 严格限制内联脚本，则弹窗/执行会失败；HttpOnly + CSP + 输出编码是主要阻断手段。

## 触发条件

- 目标为 ZBZCMS，`/cms/common/php/ajax.php?run=liuyan` 可匿名访问。
- 后台管理员会查看留言管理页（或留言内容在其他后台页面渲染）。
- 后台输出未做 HTML 转义；浏览器未启用严格 CSP。

## 利用步骤

1. 构造 POST 到 `ajax.php?run=liuyan`，`neirong` 填入验证用脚本（如 `alert(document.domain)`），其余参数按正常留言填写（`diaoyongbiaoqian`、`leixing` 可任意）。
2. 响应会回显拼接后的 `$post['neirong']`，确认内容已入库。
3. 管理员访问后台留言管理页 `/cms/admin/liuyan.php` 时脚本执行（原文验证弹窗 `what the hack`）。
4. 实战中把脚本换成窃取 Cookie/发起后台请求的 payload（如创建管理员、写模板），并注意绕过可能的浏览器 XSS 审计与 CSP。

## PoC

```http
POST /cms/common/php/ajax.php?run=liuyan HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

diaoyongbiaoqian=hacker&neirong=<script>alert("what the hack")</script>&leixing=1.1.1.1
```

说明：原文在后台 `liuyan.php` 页面触发弹窗确认；PoC 未在本机复跑。

## 变体与关联

- 同 CMS 相关弱点：未授权创建管理员（可放大 XSS 危害）见 [[web-generic-auth-zbzcms-run-ajax-insert-admin-account]]；未授权文件写入/上传见 [[web-php-rce-zbzcms-run-ajax-wenjian-edit-file-write]]、[[web-generic-file-upload-zbzcms-three-unauth-upload-php-webshell]]。
- 同类「前台留言写入、后台渲染」存储型 XSS 见 [[web-generic-xss-bluecms-guestbook-pageid-attribute-breakout]]。
- 变体：若后台有富文本编辑器，可尝试通过 HTML 属性/事件处理器绕过简单标签黑名单。

## 检测与防御

- 修复：输出编码（`htmlspecialchars`），对留言内容做标签白名单/富文本过滤；后台 Cookie 加 HttpOnly/Secure；部署 CSP 限制内联脚本。
- 检测：留言内容出现 `<script`、`onerror=`、`javascript:` 等特征；后台页面请求响应中出现异常脚本；同一 IP 批量留言。
- 响应：清理恶意留言记录，排查管理员会话是否被劫持及后台是否出现异常账号/文件。
