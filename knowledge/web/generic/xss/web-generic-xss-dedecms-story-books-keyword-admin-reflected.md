---
id: web-generic-xss-dedecms-story-books-keyword-admin-reflected
title: DedeCMS V5.7.91 UTF8 后台 story_books.php keyword 反射型 XSS：搜索参数未转义回显，构造引号闭合注入脚本
type: scenario
domain: web
path: web/generic/xss
technique: dedecms-story-books-keyword-reflected-xss
aliases:
- DedeCMS 后台 XSS
- story_books.php XSS
- DedeCMS keyword 反射 XSS
- 后台搜索框反射型 XSS
tags:
- dedecms
- php
- cms
- xss
- reflected-xss
- admin-backend
- attribute-breakout
cve: []
severity: medium
confidence: low
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: DedeCMS V5.7.91 UTF8
verification:
  verified_by: verifier-V735
  verified_at: '2026-11-14T06:40:19+08:00'
  notes: 已对照原文与唯一截图核对：截图仅为 story_books.php 第 52-79 行，显示 if($keyword!="") 时 keyword 直接拼入 $addquery 的 LIKE 子句，确未包含任何页面回显代码，也无脚本执行截图；原文只给出复现 URL 与载荷 "><script>alert("XsS")</scRiPt>，XSS 成立所需的输出未转义属原作者的推断。卡片 confidence 标 low、在原理/触发条件/一句话结论中均如实注明回显点未给出、需以目标模板为准，标注属实不过度断言。affected_versions 按原文'DedeCMS-V5.7.91-UTF8'设为 DedeCMS V5.7.91 UTF8。未验证点：回显点与脚本执行未证实、未本地复跑；无 sources/source_url。
---

## 一句话结论

DedeCMS V5.7.91 UTF8 后台 `dede/story_books.php` 的 `keyword` 参数被直接拼进 SQL 查询；原文据 payload 形态（`">` 闭合属性/标签）推断其在页面回显时未做 HTML 转义，提交 `"><script>alert(1)</script>` 可在管理员已登录并访问恶意链接时构成后台反射型 XSS。注意：原文未给出回显点代码与脚本执行截图，XSS 是否成立取决于目标模板的实际输出，故 confidence 标 low。

## 原理

- 原文代码显示 `keyword` 被直接拼接进 SQL：`$addquery .= " And (b.bookname LIKE '%$keyword%' OR b.author LIKE '%$keyword%') ";`，随后 `$query` 执行并渲染列表。SQL 拼接本身首先是一个注入面，但 XSS 是否成立取决于 `keyword` 在页面中的**输出编码**，而非 SQL 层。
- 原文 POST/GET 的 PoC 载荷为 `"><script>alert(1)</script>`：`"` 与 `>` 用于闭合回显位置的属性值/标签（说明 `keyword` 很可能被回填到类似 `<input value="$keyword">` 的 HTML 属性中），闭合后注入的 `<script>` 在浏览器解析时执行。
- 原文只给出拼接 SQL 的代码截图与复现 URL，**未展示回显点代码与脚本执行截图**；上述输出上下文为依据 payload 形态的推断，实际回显位置与过滤情况需以目标版本模板为准。
- 触发需要管理员会话：受害者（管理员）在登录后台的状态下访问构造好的 `story_books.php` 链接，脚本在其后台会话上下文中执行，可进一步读取后台页面或发起同源操作。

## 触发条件

- 目标为 DedeCMS V5.7.91 UTF8，后台 `/dede/story_books.php`（或 `uploads/dede/` 部署路径）可访问。
- `keyword` 参数在页面回显时未做 HTML 实体编码（原文未给出该代码，属待确认点）。
- 管理员已登录后台并被诱导打开攻击者构造的链接（后台反射型 XSS，非存储型、不能直接匿名触发）。

## 利用步骤

1. 确认目标后台路径与版本（DedeCMS V5.7.91 UTF8，`story_books.php` 搜索功能）。
2. 构造链接并诱导管理员访问：

```
http://target/dede/story_books.php?keyword=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E&catid=0&Submit=搜索
```

3. 若回显在属性内，`%22%3E`（`">`）闭合属性与标签后，`<script>` 执行；可把 `alert(1)` 换成读取后台页面数据或同源请求的 JS。
4. 进一步利用：后台 XSS 可代替管理员调用同源后台功能（模板编辑、文件管理、数据库备份等），结合 DedeCMS 已知后台 RCE 面扩大影响。

## PoC

```http
GET /dede/story_books.php?keyword=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E&catid=0&Submit=%E6%90%9C+%E7%B4%A2 HTTP/1.1
Host: target
Cookie: <管理员已登录会话>
```

原文使用路径为 `/DedeCMS-V5.7.91-UTF8/uploads/dede/story_books.php`，参数相同；载荷原文写作 `"><script>alert("XsS")</scRiPt>`。

## 变体与关联

- 若目标对 `"` 做了实体编码，可尝试事件属性型 payload（`<img src=x onerror=...>`）、无尖括号事件处理器或利用后台其他回显点；若 `keyword` 进入 SQL 且页面回显报错/结果，可同时评估 SQL 注入面。
- 后台反射型 XSS 的常见放大：与 CSRF 不同，XSS 在后台源内执行可直接读取 CSRF token 并调用后台接口，参考 xss→后台 RCE 的通用链。
- 关联：[[web-generic-xss-admin-session-csrf-file-upload-edit-rce]]（后台 XSS 借管理员会话调上传/编辑接口 getshell）、[[web-php-rce-dedecms-filemanage-htm-extension-blacklist-template-include]]、[[web-php-rce-dedecms-homepageset-task-do-stored-file-write]]（DedeCMS 后台 RCE 面）。

## 检测与防御

- 对 `keyword` 等所有回显字段按 HTML 上下文做输出编码（`htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8')`），不要只依赖 SQL 层过滤；模板中的回填值统一转义。
- 后台管理界面部署 CSP（禁止内联脚本）、对输入做长度/字符白名单校验；管理后台限制来源 IP 或加二次认证，降低诱导管理员点击恶意链接的成功率。
- WAF/日志对 `keyword` 等参数中的 `"><script`、`%22%3E%3Cscript`、事件属性 payload 做告警；提醒管理员不要点击陌生后台链接。
