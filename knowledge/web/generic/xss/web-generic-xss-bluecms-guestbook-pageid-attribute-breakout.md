---
id: web-generic-xss-bluecms-guestbook-pageid-attribute-breakout
title: BlueCMS 留言板 page_id 未编码输出到 hidden input：addslashes 加的反斜杠在 HTML 中无效，引号仍可闭合属性触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: addslashes-html-context-attribute-breakout-xss
aliases:
- BlueCMS 留言板XSS
- guest_book page_id XSS
- addslashes 对HTML无效
- 属性闭合XSS
- 隐藏域逃逸
tags:
- xss
- php
- reflected
- attribute-breakout
- addslashes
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
  verified_at: '2026-11-15T12:20:23+08:00'
  notes: 已对照原文与本地图片核对：send 分支 content 做 htmlspecialchars、page_id 拼入 showmsg 跳转 URL、隐藏域 value 未编码，反斜杠+引号闭合属性截图一致；未执行命令。dedup 推荐 new。
---

## 一句话结论

BlueCMS 留言板 `guest_book.php` 把 `page_id` 原样输出到 `<input type="hidden" name="page_id" value="...">` 的 value 属性中；全局 `deep_addslashes()` 只把 `"` 转成 `\"`，而反斜杠在 HTML 里没有转义含义，`page_id="><script>alert(1)</script>` 仍会闭合属性并执行，形成反射型 XSS。

## 原理

- 数据流：`guest_book.php?act=send` 提交留言时 `content` 经过 `htmlspecialchars()`，但 `showmsg('...', 'guest_book.php?page_id='.$_POST['page_id'])` 把未过滤的 `page_id` 拼进跳转 URL；留言板页面再把 `page_id` 回填到隐藏域 `<input type="hidden" name="page_id" value="128" />`，模板未做 HTML 编码。
- 全局过滤：`include/common.inc.php` 用 `deep_addslashes()`（即 `addslashes`）处理 GET/POST/COOKIE/REQUEST，`"` 变成 `\"`。但 `addslashes` 是为 SQL 字符串设计的转义，HTML 解析器不把 `\` 当转义符：`value="\"><script>...` 中反斜杠只是 value 的字面内容，紧跟的 `"` 仍然结束属性，`>` 结束标签，`<script>` 正常执行。
- 与 SQL 注入过滤的关系：过滤手段与输出上下文不匹配——数据要进 HTML 属性，就应按 HTML 规则编码（`htmlspecialchars($v, ENT_QUOTES)`），而不是按 SQL 规则加反斜杠。
- 原文验证：POST `content=12&page_id=123` 后查看页面源码，`page_id` 出现在隐藏域 value 中；把 page_id 换成 `"><script>alert(1)</script>` 后成功弹窗。

## 触发条件

- 目标页面存在把请求参数回显到 HTML 属性/文本、且只经过 `addslashes` 一类 SQL 转义的应用（BlueCMS 默认全局过滤即此形态）。
- 参数 `page_id` 未被 `intval` 或白名单校验（留言板分页参数）。
- 受害者访问带 payload 的链接或提交表单后跳转；无需登录。

## 利用步骤

1. 正常提交一次留言（POST `act=send&content=12&page_id=123`），确认留言板页面源码中 `page_id` 被回填到 `value="..."`。
2. 构造 `page_id="><script>alert(1)</script>`（可 URL 编码为 `%22%3E%3Cscript%3Ealert(1)%3C/script%3E`），通过提交表单或直接请求留言板页面。
3. 页面输出变为 `value="\"><script>alert(1)</script>"`，浏览器在引号处闭合属性并执行脚本。
4. 将 `alert(1)` 换成读取 `document.cookie` 或发起后台请求的代码，配合社工链接投递。

## PoC

```http
POST /guest_book.php?act=send HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

content=12&page_id=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E
```

```text
# 跳转后的页面源码（节选）
<input type="hidden" name="page_id" value="\"><script>alert(1)</script>" />
```

## 变体与关联

- 变体：若目标只转义单引号而属性用单引号包裹，可用 `' onmouseover='alert(1)` 一类事件属性注入；属性无引号时可直接空格分隔注入 `onerror=`。
- 变体：`page_id` 若同时进入 SQL（分页查询），加 `intval` 修复输出后仍要检查 SQL 层是否可用同类 payload 报错注入。
- 关联：[[web-generic-xss-sql-error-message-query-reflection]]、[[web-generic-xss-bluecms-news-content-filter-data-blacklist-bypass]] 是同一 CMS 的其它 XSS 点；SQL 转义与 HTML 编码混用的通用缺陷可参考 `web/generic/xss` 目录内「编码上下文不匹配」类卡片。
- 边界：输出前做 `htmlspecialchars`/`ENT_QUOTES`、或 `page_id` 改为 `intval` 后失效；CSP 可阻断内联脚本。

## 检测与防御

- 检测：留言板 URL/表单参数包含 `"`、`'`、`>`、`<script`、`onerror=`；页面源码中 value 属性内出现反斜杠后跟引号的可疑组合。
- 修复：按输出上下文编码——HTML 属性使用 `htmlspecialchars($page_id, ENT_QUOTES, 'UTF-8')`；分页参数直接 `intval`。
- 加固：统一模板引擎自动转义；对 `addslashes` 处理过的数据在 HTML 输出前重新编码；部署 CSP。
