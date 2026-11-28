---
id: web-generic-xss-bluecms-news-content-filter-data-blacklist-bypass
title: BlueCMS 会员发布新闻 content 只过 filter_data 标签黑名单：img/svg/a/button 绕过写入文章表，管理员编辑时触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: stored-xss-tag-blacklist-bypass-cms
aliases:
- BlueCMS 存储型XSS
- filter_data 绕过
- bluecms 新闻内容XSS
- 标签黑名单绕过
- 后台编辑触发XSS
tags:
- xss
- php
- stored
- blacklist-bypass
- cms
- source-audit
- bluecms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V816
  verified_at: '2026-11-15T12:20:21+08:00'
  notes: 已对照原文与本地图片核对：do_add_news 分支 title/color/author/source 走 htmlspecialchars、content 仅 filter_data 黑名单，INSERT article 语句及发布/编辑触发截图一致；未执行命令。dedup 推荐 new。
---

## 一句话结论

BlueCMS 会员中心发布新闻时，`title/color/author/source` 都经过 `htmlspecialchars()`，唯独 `content` 只经过 `filter_data()` 这个只删 `script/iframe/frame/meta/link` 标签的正则黑名单，`<img src=1 onerror=alert(1)>`、`<svg onload=...>`、`<a href=javascript:...>`、`<button onclick=...>` 均可原样写入 `blue_article` 表，管理员在后台编辑该新闻时触发存储型 XSS。

## 原理

- 源码（user.php `act=do_add_news` 分支）：`$content = !empty($_POST['content']) ? filter_data($_POST['content']) : '';`，其余字段均为 `htmlspecialchars(trim($_POST[...]))`；随后 `INSERT INTO ... article (..., content, ...) VALUES (..., '$content', ...)` 直接入库。
- `filter_data()` 实现：`preg_replace("/<(\/?)(script|i?frame|meta|link)(\s*)[^<]*>/", "", $str)`，只匹配 `script/iframe/frame/meta/link` 这几种标签，且大小写敏感（无 `/i` 修饰符）。未删除 `img/svg/a/button` 等带事件属性的标签，也未做实体编码。
- 危害路径：前台注册用户即可发布；管理员（或任何查看/编辑该新闻的后台用户）打开编辑页时，数据库中的 HTML 在后台域渲染，XSS 以管理员会话执行，可读取/外带 Cookie、代替管理员操作。
- 黑名单的固有缺陷：枚举危险标签必然遗漏仍可执行脚本的标签/属性；只做一次 `preg_replace` 还能被嵌套标签、大小写、编码变形绕过。
- 原文还演示了同一 CMS 的其它 XSS 点：`ad_js.php` 的 `ad_id`（反射）、`guest_book.php` 的 `page_id`（属性逃逸），说明「同一审计对象里 XSS 往往多点并存」。

## 触发条件

- BlueCMS 前台用户已登录（会员中心发布新闻需要 `$_SESSION['user_id']`）。
- 新闻分类 `cid` 为必填整数，可填任意存在的分类 ID；`title` 非空。
- 后台未对文章内容做二次过滤/转义（编辑页直接输出模板）。
- 若 `$_CFG['news_is_check']` 开启，新闻需审核后展示，但管理员在审核/编辑页仍会触发。

## 利用步骤

1. 登录前台会员账号，打开「发布新闻」页面（`user.php?act=do_add_news`）。
2. 填写必填项：`title`、`cid`，`content` 填入事件型标签 payload，例如 `<img src=1 onerror=alert(1)>`。
3. 提交后提示「发布新闻成功」，新闻进入列表（是否审核取决于配置）。
4. 管理员在后台或会员中心点击「编辑」查看该新闻时，payload 执行；替换为读取 `document.cookie` 或构造后台操作请求即可扩大影响。

## PoC

```http
POST /user.php?act=do_add_news HTTP/1.1
Host: target
Cookie: BLUE[user_id]=<id>; PHPSESSID=<session>
Content-Type: application/x-www-form-urlencoded

title=12&cid=123&content=%3Cimg%20src%3D1%20onerror%3Dalert(1)%3E
```

```text
# 回显：发布新闻成功；新闻列表出现标题 12，点击「编辑」触发 alert(1)
```

变体 payload（均可绕过 filter_data）：

```html
<a href=javascript:alert(1)>x</a>
<svg onload=alert(1)>
<button onclick=alert(1)>x</button>
<ScRiPt>alert(1)</ScRiPt>
```

## 变体与关联

- 变体：正则无 `/i`，`<SCRIPT>` 大小写变形同样绕过（按源码推断）；双重写 `<scr<script>ipt>` 等嵌套手法可应对更严格的单次替换。
- 变体：`descript` 字段由 `mb_substr(html2text($_POST['content']),0,90)` 生成，若其它页面直接输出摘要，也可能形成二次注入点，需另行验证。
- 关联：[[web-generic-xss-sql-error-message-query-reflection]] 是同一 CMS `ad_js.php` 的反射型 XSS；[[web-generic-xss-bluecms-guestbook-pageid-attribute-breakout]] 是留言板属性逃逸型反射 XSS。
- 边界：把 `content` 改为白名单 HTML 清洗（如 HTMLPurifier）或输出时统一编码后失效。

## 检测与防御

- 检测：文章 `content` 中出现 `onerror=`、`onload=`、`javascript:`、`<svg`、`<img` 等未见白名单的标签属性；发布接口对 `filter_data` 命中率异常低。
- 修复：服务端输出编码（编辑页对 `content` 做 `htmlspecialchars` 或按富文本白名单清洗），不要依赖标签黑名单；富文本编辑器使用成熟的 HTML 清洗库。
- 加固：后台与前台 Cookie 隔离（不同域/Path、`HttpOnly`）；发布内容先审后发；对存储内容做定期扫描与告警。
