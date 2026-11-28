---
id: web-generic-xss-ofcms-comment-content-stored
title: OFCMS 评论接口 comment_content 未过滤入库：新闻页渲染未转义导致存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: ofcms-comment-content-stored-xss
aliases:
- OFCMS 存储型 XSS
- CommentApi save XSS
- comment_content XSS
- JFinal CMS 评论 XSS
tags:
- java
- ofcms
- jfinal
- xss
- stored
- comment
- anon
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V804
  verified_at: '2026-11-15T06:18:07+08:00'
  notes: 已对照原文全文与 44 张图片核对：CommentApi#save 用 getParamsMap + comment_ip + Db.update(Db.getSqlPara("cms.comment.save"))、? 占位符预编译不构成 SQLi、comment_content 原样入库并在新闻页渲染、匿名 /api/** 均与原文一致。核对修正：原文抓包实际接口为 POST/GET /ofcms-admin/api/v1/comment/save.json（截图 27），卡片原写 comment.save.json，已同步修正 staging 与 knowledge 的入口、利用步骤与 PoC 路径。未验证点：原文截图请求方法栏显示 GET（Burp Raw 首行），接口语义为保存；未复跑；原文未给版本，affected_versions 不填；frontmatter 无 sources/source_url。
---

## 一句话结论

OFCMS 的评论保存接口把前端提交的 `comment_content` 等参数放进参数化 SQL 写入评论表——SQL 本身预编译、不能注入，但内容没有做任何 HTML 过滤；新闻/文章页把评论原样输出，任意访客提交 `<script>alert(1)</script>` 即可形成存储型 XSS，在浏览该页面的用户（包括后台管理员）浏览器中执行。

## 原理

- **入口**：评论保存接口为 `/ofcms-admin/api/v1/comment/save.json`，Shiro 配置里 `/api/** = anon`，前端页面可直接调用；参数包括 `comment_content`、`content_id`、`site_id`、`check_status` 等。
- **保存逻辑**：`CommentApi#save` 用 `getParamsMap()` 收集请求参数，补上 `comment_ip`（真实 IP），再执行 `Db.update(Db.getSqlPara("cms.comment.save", params))`。SQL 模板用 `?` 占位符并由 JFinal 预编译填充，所以 `comment_content` 不会改变 SQL 结构，不构成 SQL 注入。
- **缺失的环节**：参数化只保护数据库语法，不保护输出。评论内容原样存入 `of_cms_comment` 表，新闻/文章模板在渲染评论时没有按 HTML 上下文做实体编码，浏览器把存储的 `<script>` 当作页面脚本执行。
- **为什么成立**：存储型 XSS 的关键是“存储时的上下文”和“渲染时的上下文”不一致——入库时是 SQL 字符串值（安全），出库后进入 HTML 文档（危险）。文章指出几乎页面所有可评论的位置都存在同样问题。
- **危害放大**：评论接口匿名可用，攻击者无需账号即可投放载荷；若管理员在后台审核/预览评论，载荷会在后台会话上下文中执行，可进一步发起同源管理操作。

## 触发条件

- 目标为 OFCMS 且评论保存接口可达（`/api/**` 未做登录限制）。
- 评论内容会在某个新闻/文章/公司页面被渲染，且输出时未做 HTML 编码。
- 页面没有严格 CSP 阻断内联脚本；Cookie 未全部设置 HttpOnly 时可直接读取会话。

## 利用步骤

1. 打开任意可评论的新闻或公司页面，抓取页面自动提交的 `comment/save.json` 请求，记录 `content_id`、`site_id`、`check_status` 等参数。
2. 把 `comment_content` 改为 `<script>alert(1)</script>`（或 `<img src=x onerror=alert(1)>`），其余参数保持页面原值，发送请求。
3. 访问对应新闻页，确认弹窗；若内容需审核，则等待审核通过或寻找直接渲染评论的前台页面。
4. 武器化：把 alert 换成读取 `document.cookie`、调用同源接口（加管理员、改配置）或外带数据的脚本；针对后台审核页可尝试触达管理员。

## PoC

```http
GET /ofcms-admin/api/v1/comment/save.json?comment_content=%3Cscript%3Ealert(1)%3C%2Fscript%3E&content_id=47&site_id=1&check_status=1&_=1664024122682 HTTP/1.1
Host: target:8081
Cookie: JSESSIONID=<前台会话>
```

```html
<!-- 新闻页渲染评论后，浏览器执行 -->
<script>alert(1)</script>
```

## 变体与关联

- 变体：评论需要登录/审核时，注册普通用户提交；若审核列表直接渲染原文，则形成后台盲打存储型 XSS。
- 变体：若输出点做了部分过滤，可尝试 `<img src=x onerror=...>`、`<svg onload=...>`、大小写/编码/属性分隔符变体；有 CSP 时改用同源 JSONP/上传点等载体。
- 关联：[[web-generic-xss-jfinalcms-guestbook-getmodel-stored-admin-review]]（同为 JFinal 系 CMS 的留言存储型 XSS）、[[web-generic-xss-inxedu-question-title-content-stored]]（内容字段存储型 XSS）、[[web-generic-xss-comment-autolink-title-unescaped-stored]]（评论自动链接锚文本未转义）。
- 边界：参数化 SQL 使该点不构成 SQL 注入，XSS 与 SQLi 是两个不同的 sink；若模板对评论做了实体编码或部署了严格 CSP，此载荷失效。

## 检测与防御

- 防御：评论输出按 HTML 上下文做实体编码（模板引擎默认转义或 `escapeHtml`）；富文本用白名单过滤；对 `comment_content` 做长度与标签白名单校验。
- 防御：严格 CSP（nonce/hash，禁用 unsafe-inline）；敏感 Cookie 设 HttpOnly/SameSite；评论接口按需登录并做频率限制。
- 检测：请求参数中出现 `<script`、`onerror`、`onload`、`javascript:` 等片段；对评论区内容做存储型 XSS 扫描；WAF 规则覆盖编码变体。
- 认识边界：SQL 预编译不能替代输出编码，存储型 XSS 的根因在渲染上下文。
