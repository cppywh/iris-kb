---
id: web-generic-xss-sql-error-message-query-reflection
title: SQL 报错页原样回显查询语句导致的反射型 XSS：BlueCMS ad_js.php 与熊海CMS 后台登录
type: scenario
domain: web
path: web/generic/xss
technique: sql-error-message-reflection-xss
aliases:
- SQL报错回显XSS
- 报错注入点变XSS
- 数据库错误页反射XSS
- BlueCMS ad_js XSS
- 熊海CMS 登录框XSS
tags:
- xss
- php
- mysql
- error-based
- reflected
- cms
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V816
  verified_at: '2026-11-15T12:20:19+08:00'
  notes: '已对照原文与本地图片核对：BlueCMS 报错页回显完整 SQL（Error: Query error:...）、熊海登录 user 报错信息携带<script>；登录点弹窗与 cookie 截图来自原文外链图，本地图未含，按正文与源码判定；未执行命令。dedup 推荐 new。'
---

## 一句话结论

当 PHP 应用把 `mysql_query(...) or die('...'.mysql_error())` 或数据库封装的错误页直接输出到响应时，错误信息里会带上包含用户输入的完整/部分 SQL 语句；在注入点里放入 `<script>` 等 HTML 片段使查询报错，脚本会随错误页原样渲染，SQL 注入点同时变成反射型 XSS（BlueCMS `ad_js.php?ad_id=`、熊海CMS `admin/?r=login` 的 `user` 均实测弹窗）。

## 原理

- **错误页回显查询串**：BlueCMS 的数据库封装在查询失败时输出 `Error: Query error:<完整 SQL>`；熊海CMS 登录逻辑是 `$query="SELECT * FROM manage WHERE user='$user'"; mysql_query($query) or die('SQL语句有误：'.mysql_error());`。两者都把含攻击者输入的 SQL 原文/MySQL 报错片段写进 HTML 响应，且没有做 `htmlspecialchars`。
- **为什么能执行**：响应是 `text/html`，浏览器按 HTML 解析。BlueCMS 的 payload `ad_id=1 <script>alert(/quan9i/)</script>` 使 `SELECT * FROM blue_ad WHERE ad_id =1 <script>...` 语法错误，错误页把 `<script>` 原样带回；熊海CMS 的 payload `user=1'adn<script>alert(1)</script>#` 让 MySQL 报错信息中的 `near '...'` 片段包含脚本，登录页直接执行。
- **与 SQL 注入的关系**：这类错误页依赖「能看见数据库报错」，本身就是报错注入的出口；同一个参数既能用 `extractvalue/updatexml` 读数，也能直接塞 HTML 标签打 XSS。作者把 ad_js 的注入参数直接改成 `<script>` 后弹窗，说明输出未编码而非仅在 SQL 层可控。
- **过滤的局限**：BlueCMS 的 `deep_addslashes()`（`addslashes`）只处理引号/反斜杠/NUL，`<script>` 不在转义范围，且数字上下文注入不需要引号；熊海CMS 登录参数完全未过滤。
- **信息价值**：XSS 在后台登录页/广告页等场景可窃取管理员 Cookie（原文随后演示了读取 Cookie），比单纯弹窗更接近会话劫持。

## 触发条件

- 应用在查询失败时把完整 SQL 或 `mysql_error()` 输出到页面（PHP 5 时代 `or die(mysql_error())` 常见，`display_errors=On`）。
- 注入参数所在的 SQL 上下文能被 `<`、`>`、空格等字符原样带入错误信息（数字上下文、未过滤字符串均可）。
- 受害者（如管理员）访问带 payload 的 URL 或提交被污染的表单；若响应无 CSP/HttpOnly 缺失，可直接窃取会话。

## 利用步骤

1. BlueCMS：访问 `ad_js.php?ad_id=1 <script>alert(/quan9i/)</script>`，SQL 语法错误后错误页回显查询串，脚本执行。
2. 熊海CMS：向后台登录页提交 `user=1'adn<script>alert(1)</script>#&password=1&login=yes`，SQL 报错信息中带出脚本，登录页执行；把 `alert(1)` 换成读取 `document.cookie` 的代码即可外带管理员会话。
3. 若空格/尖括号被 WAF 拦截，可尝试事件型标签（`<svg onload=...>`、`<img src=1 onerror=...>`）或对 `<script>` 做大小写/编码变形；优先确认错误页是否原样输出。
4. 与报错注入配合：同一参数先用 `order by`/`extractvalue` 判断字段与库名，再决定 XSS payload 的放置长度（错误信息常只回显部分片段）。

## PoC

```http
GET /ad_js.php?ad_id=1%20%3Cscript%3Ealert(/quan9i/)%3C/script%3E HTTP/1.1
Host: target
```

```text
# 响应（节选）
Error: Query error:SELECT * FROM blue_ad WHERE ad_id =1 <script>alert(/quan9i/)</script>
```

```http
POST /admin/?r=login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

user=1%27adn%3Cscript%3Ealert(1)%3C/script%3E%23&password=1&login=yes
```

## 变体与关联

- 变体：错误页只回显 `mysql_error()` 时，payload 需让报错片段包含脚本（如把脚本放在语法错误位置附近，熊海CMS 登录即是此形态）。
- 变体：SQL 注入可读库后，把 `<script>` 写入数据库字段并在后台列表页回显，则升级为存储型 XSS（见 [[web-generic-xss-bluecms-news-content-filter-data-blacklist-bypass]]）。
- 关联：[[web-generic-sqli-bluecms-adjs-ad-id-union-injection]] 是同一参数 ad_js.php 的联合注入；[[web-generic-sqli-xhcms-multi-point-updatexml-error-injection]] 是熊海CMS 登录点同一 sink 的报错注入利用。
- 边界：关闭错误回显、统一错误页或对错误输出做 HTML 编码后失效；CSP 可限制内联脚本执行。

## 检测与防御

- 检测：响应体出现 `Query error:`、`SQL语句有误`、`XPATH syntax error` 等错误前缀并包含 `<script`/`onerror=`；请求参数同时出现 SQL 关键字与 HTML 标签。
- 修复：错误信息只写服务端日志，不输出到响应；必须输出时对整段错误做 `htmlspecialchars($msg, ENT_QUOTES, 'UTF-8')`；参数化查询消除 SQL 注入入口。
- 加固：`display_errors=Off`，统一 500 错误页；会话 Cookie 设置 `HttpOnly`、`Secure`；部署 CSP 禁止内联脚本；WAF 对「SQL 关键字 + HTML 标签」组合做拦截。
