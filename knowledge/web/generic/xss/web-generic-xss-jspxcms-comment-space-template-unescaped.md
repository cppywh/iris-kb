---
id: web-generic-xss-jspxcms-comment-space-template-unescaped
title: jspxcms 评论存储型 XSS：评论列表模板 escape 转义，个人空间评论包含页未转义
type: scenario
domain: web
path: web/generic/xss
technique: jspxcms-comment-stored-xss-unescaped-space-template
aliases:
- jspxcms XSS
- /comment_submit 存储型 XSS
- sys_member_space_comment.html
- space/{id}?type=comment
- Freemarker escape 遗漏
- 评论两处输出转义不一致
tags:
- java
- jspxcms
- xss
- stored-xss
- freemarker
- cms
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:33:54+08:00'
  notes: 已对照原文与图03-20核对：/comment_submit 的 text 原样入库（图06-09 调试见 bean.text=<script>alert(1)</script>）、评论列表模板 sys_comment_list.html 使用 [#escape x as (x)!?html] 而 /comment_list 响应中已实体编码（图10-16），sys_member_space.html 在 Param.type=='comment' 时 include sys_member_space_comment.html（图17），MemberController /space/{id} 触发，图20 实测 /space/31?type=comment 弹窗。dedup 除自身外均 related，非同链。核对时从 PoC 中删除原请求不存在的 site=0 参数（原文请求字段为 text/captcha/ftype/fid/status_0/status_1/nextUrl），staging 与 knowledge 同步。原文以 jspxcms 9.0.0 复现，未标注受影响版本区间，未设置 affected_versions。
---

## 一句话结论

jspxcms 的评论提交 `/comment_submit` 只做敏感词替换就把内容入库，文章页的评论列表模板 `sys_comment_list.html` 用 Freemarker `[#escape x as (x)!?html]` 做了 HTML 实体编码，但个人空间页面在 `type=comment` 时包含的 `sys_member_space_comment.html` 没有 escape 标签，评论内容原样输出：攻击者注册用户后提交 `<script>` 评论，诱导他人访问 `/space/{自己的用户id}?type=comment` 即触发存储型 XSS。

## 原理

- **输入不过滤、输出决定 XSS**：`CommentController` 的 `submit` 方法只调用 `sensitiveWordService.replace(text)` 做敏感词替换，随后 `comment.setText(text)` 原样保存，service/dao 层不做 HTML 编码；因此 `<script>` 能完整落库（调试时 `bean.text` 为 `<script>alert(1)</script>`）。
- **同一数据两处输出、转义不一致**：文章评论列表走 `/comment_list` → `site.getTemplate(tpl)` 得到 `/1/default/sys_comment_list.html`，该模板整体包在 `[#escape x as (x)!?html]` 中，输出时评论内容变成 `&lt;script&gt;...`，所以文章页看不到弹窗；而个人空间页 `sys_member_space.html` 在 `Param.type == 'comment'` 时 `[#include 'sys_member_space_comment.html']`，该模板缺少 escape 标签，浏览器按 HTML 解析评论内容。
- **为什么成立**：FreeMarker 默认输出不会自动 HTML 转义（除非配置 output_format 或使用 `?html`/escape 标签）；安全责任落在每个模板上。开发者只在主评论列表模板加了 escape，遗漏了用户空间评论模板，攻击面就来自「同一个存储字段的另一条渲染路径」。
- **可达性**：`MemberController` 的 `@RequestMapping({"/space/{id}", SITE_PREFIX_PATH + "/space/{id}"})` 暴露个人空间，`id` 为数字用户 id；注册用户在文章下评论不需要后台权限，评论通过审核/或当前用户可见的路径进入空间页。

## 触发条件

- 目标为存在该模板与评论功能的 jspxcms 版本（原文以 jspxcms 9.0.0 部署复现）。
- 攻击者可注册普通用户并提交评论（验证码可人工通过或借助其它绕过）。
- `sys_member_space_comment.html` 未使用 escape/`?html` 输出评论字段，且空间页对访客可达。
- 受害者（普通用户或管理员）访问攻击者个人空间的评论页。

## 利用步骤

1. 注册账号并打开任意文章，在评论框填入 XSS payload（如 `<script>alert(document.domain)</script>`），提交并抓包记录 `POST /comment_submit`。
2. 访问自己的个人空间 `GET /space/{自己的用户id}?type=comment`，确认评论内容以 HTML 解析（弹窗）。
3. 若个人空间默认仅本人可见，可把 payload 换成更适合投递的载荷（窃取 Cookie、伪造请求），并把链接通过站内消息、评论回复等途径投递给管理员或其他用户。
4. 攻击者也可把 payload 放在自己的评论中，等待管理员在后台或前台访问该空间页触发。

## PoC

提交评论：

```http
POST /comment_submit HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: JSESSIONID=<session>

text=%3Cscript%3Ealert(1)%3C%2Fscript%3E&fid=<文章id>&ftype=Info&captcha=<验证码>
```

触发（登录或游客访问该用户空间评论页）：

```http
GET /space/<用户id>?type=comment HTTP/1.1
Host: target
```

页面弹出 `alert(1)`（原文实测 `/space/31?type=comment` 触发）。

## 变体与关联

- 同类「同一存储数据多条输出路径、转义不一致」：[[web-generic-xss-yxcms-html-in-html-out-decode-stored-xss]]（输入端 htmlspecialchars、后台输出又 htmlspecialchars_decode）、[[web-generic-xss-jfinalcms-guestbook-getmodel-stored-admin-review]]（留言进后台审核页）。
- 审计思路：搜索评论/留言/昵称等用户可控字段的全部渲染模板，逐个确认是否处于 `[#escape]`、`?html` 或 `output_format` 覆盖范围内；FreeMarker 的 `[#include]` 不会继承外层 escape 设置。
- 若 `<script>` 被敏感词/长度限制，可改用 `<img src=x onerror=...>`、事件属性或 SVG 载荷。

## 检测与防御

- **统一输出编码**：FreeMarker 配置 `output_format=HTML` 并启用自动转义，或所有输出用户数据的模板统一使用 `[#escape x as (x)!?html]`；禁止仅依赖输入过滤。
- **富文本白名单**：评论允许有限格式时使用 HTML 白名单清洗（如 OWASP Java HTML Sanitizer），并保持输出编码。
- **检测**：评论内容含 `<script`、`onerror=`、`javascript:` 等特征；监控 `/space/{id}?type=comment` 的异常访问与弹窗载荷回显。
