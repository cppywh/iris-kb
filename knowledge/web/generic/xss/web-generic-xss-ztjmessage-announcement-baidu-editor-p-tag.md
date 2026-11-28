---
id: web-generic-xss-ztjmessage-announcement-baidu-editor-p-tag
title: ZTJmessage 公告百度富文本编辑器存储型 XSS：抓包去掉包裹的 p 标签让 script 原样入库执行
type: scenario
domain: web
path: web/generic/xss
technique: ztjmessage-announcement-editor-p-tag-stored-xss
aliases:
- ZTJmessage 公告 XSS
- 百度富文本编辑器 XSS
- UEditor 公告存储 XSS
- 删除 p 标签绕过
tags:
- web
- xss
- stored-xss
- php
- cms
- rich-text-editor
- ueditor
- announcement
- ztjmessage
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V829
  verified_at: '2026-11-15T21:14:23+08:00'
  notes: 已对照原文与截图核对：后台 location=announcement 留言板首页公告使用百度富文本编辑器（图41），Burp 抓包提交 AnnouncementInputKey/SaveSiteInfo/ANNOUNCEMENT（图42，值已是裸 <script>alert(1)</script>），原文说明通过删除包裹的 p 标签绕过编辑器处理，前台公告区原样渲染并弹窗（图44）与卡文一致；字段名 ANNOUNCEMENT/AnnouncementInputKey 均有截图依据，非杜撰。confidence medium 合理（p 标签包裹细节原文未展开）。dedup siteinfo 卡为同 CMS 不同入口，其余候选非同链。原文未声明版本，未设 affected_versions。未验证点：编辑器具体包裹形态未复现。
---

## 一句话结论

ZTJmessage 后台「系统公告」使用百度富文本编辑器提交内容，编辑器/页面会把输入包进 `<p>` 等标签；抓包修改 `ANNOUNCEMENT` 参数、删除包裹的 `<p>` 标签让值变为裸 `<script>alert(1)</script>`，保存后前台公告区原样渲染，形成对所有访客的存储型 XSS。

## 原理

- **入口**：后台 `admin/index.php?location=announcement` 是留言板公告编辑页，提交字段 `ANNOUNCEMENT`（以及 `AnnouncementInputKey`、`SaveSiteInfo` 等），服务端把公告写入配置/数据库。
- **编辑器包装**：页面使用百度富文本编辑器（UEditor 系）产生富文本 HTML；直接输入 `<script>` 时，请求中的值通常被包成 `<p>...</p>` 或被编辑器处理，浏览器端不一定执行。
- **绕过点**：抓包后删除 `<p>` 包裹（原文「直接可以抓包删除 p 标签」），使提交的 `ANNOUNCEMENT` 为完整的 `<script>alert(1)</script>`；服务端未对公告内容做 HTML 净化/转义，原样保存。
- **输出**：前台留言板首页的「公告」区域直接输出该内容，浏览器执行脚本；文章在前台成功弹窗。
- **为什么持久**：公告属于站点级内容，所有访问留言板/首页的访客都会加载，属于存储型 XSS。

## 触发条件

- 目标为 ZTJmessage CMS，后台公告编辑功能可用且已登录（管理员/公告权限）。
- `ANNOUNCEMENT` 服务端不做 HTML 白名单/转义，前端公告模板直接输出。
- 能抓包修改编辑器提交值（Burp 等），并拿到 `AnnouncementInputKey` 等会话字段。
- 站点无 CSP 禁止内联脚本。

## 利用步骤

1. 登录后台，进入 `admin/index.php?location=announcement`，在编辑器输入 `<script>alert(1)</script>` 并点击保存。
2. 用 Burp 拦截提交请求，删除 `ANNOUNCEMENT` 值外层包裹的 `<p>`/转义（使其成为裸 `<script>`），保留 `AnnouncementInputKey`、`SaveSiteInfo` 等字段后放行。
3. 访问前台留言板/首页，查看公告区域源码是否出现未转义脚本并弹窗。
4. 替换为实际载荷（窃取 Cookie、伪造后台请求等）。

## PoC

```http
POST /ZTJmessage/admin/index.php?location=announcement HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<后台会话>

AnnouncementInputKey=<页面key>&SaveSiteInfo=&ANNOUNCEMENT=<script>alert(1)</script>
```

说明：原始表单提交时 `ANNOUNCEMENT` 可能为 `&lt;p&gt;&lt;script&gt;...` 或被包裹的 `<p>`；文章的实际做法是在 Burp 中删除 p 标签后放行。文章截图显示前台公告区成功执行 `alert(1)`。

## 变体与关联

- 变体：若 `<script>` 被过滤，可尝试 `<img src=x onerror=alert(1)>`、`<svg/onload=...>`，或利用编辑器允许的富文本标签（`<a href="javascript:...">`、`<iframe srcdoc=...>`）构造点击/自动触发载荷。
- 变体：同一 CMS 的其它富文本字段（留言内容、公告等）若输出不做净化，均可套用「编辑器包装 → 抓包改原始值」思路。
- 关联：[[web-generic-xss-ztjmessage-siteinfo-statcode-stored]]（同一 CMS 后台配置字段的存储型 XSS，入口不同）；[[web-generic-xss-newbeemall-goods-detail-stored]]（后台富文本字段前台原样渲染的同类问题）。

## 检测与防御

- 修复：公告内容入库前做 HTML 白名单净化（DOMPurify/HTMLPurifier），禁止 `<script>`、事件属性、`javascript:`；输出时按上下文转义。
- 编辑器：不要只依赖前端编辑器限制，服务端必须重新校验；对富文本字段使用白名单标签/属性。
- 会话与浏览器：Cookie 设 `HttpOnly`/`SameSite`；部署 CSP 禁止内联脚本。
- 检测：`location=announcement` 请求的 `ANNOUNCEMENT` 含 `<script`、`onerror=`、`onload=`、`javascript:`、`<iframe`；前台公告区响应出现未预期脚本标签；后台配置/公告表出现 HTML 标签。
