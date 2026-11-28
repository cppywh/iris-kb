---
id: web-generic-xss-oasys-stored-multi-endpoint
title: oasys OA 多处存储型 XSS：部门/用户/便签/笔记/文件管理写入无过滤，部门名与便签标题即可触发
type: scenario
domain: web
path: web/generic/xss
technique: oasys-stored-xss-multi-endpoint
aliases:
- oasys 存储 XSS
- 部门管理 XSS
- 便签标题 XSS
- 笔记标题 XSS
- 文件管理新建文件夹 XSS
- oa_system XSS
tags:
- java
- springboot
- xss
- stored-xss
- oasys
- oa
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V787
  verified_at: '2026-11-14T22:32:21+08:00'
  notes: 已对照原文与全部图核对：deptedit adddept→deptdao.save 无过滤（图11/12）且电话字段注入弹框（图09/10）；usereditpost→udao.save 无过滤（图14/16）、表单回填（图13）与流程详情触发（图17）；便签 /writep savepaper→ndao.save 无过滤（图52），CSRF 写入便签在用户面板弹框（图53/55，admin 208 条 图48/51）；文件管理新建文件夹名弹框（图44）；笔记 Note 标题/正文直存（图38/39）。本次修正：标题与结论由『部门/用户/便签/文件管理直接 JPA save』改为『写入无过滤』并补充笔记端点；便签 PoC 参数 concet→concent，文件夹字段名注明原文未给。未验证点：笔记仅见存储/回显未见弹框截图；未本机复跑；无版本号。dedup related（spring-rbac 用户/部门名 XSS 不同产品）非同链，dup-scan 无 pair。
---

## 一句话结论

oasys OA 的多个业务表单（部门管理 adddept、用户管理 usereditpost、便签 savepaper、笔记 Note、文件管理新建文件夹）把用户输入原样入库、模板渲染时不做 HTML 转义，存储型 XSS 在全站多处成立：部门「电话」填 `x"><script>alert("XSS")</script>`、便签标题填 `111"><script>alert("XSS")</script>`、新建文件夹名填 `<img src=1 onerror=alert(1) />` 均实测弹框；原文另在笔记管理用标题 `<script>alert("123")</script>` 验证 Note 直存。管理员浏览列表/详情即触发，可用于会话劫持或与 CSRF 组合打后台操作。

## 原理

- **统一的缺失**：`DeptController.adddept()` 只做 `@Valid` 校验与 `deptdao.save(dept)`；`usereditpost()` 把 `user2` 各字段（tel/realName/email/address/学历/院校/身份证/银行账号/工资等）赋值后 `udao.save(user2)`；便签 `savepaper()` 把 `Notepaper npaper`（title/concent）直接 `ndao.save(npaper)`；笔记 `new Note(note2.getTitle(), note2.getContent(), ...)` 同样把标题/正文直存（原文调试变量见 `<script>alert("123")</script>`）；文件管理新建文件夹把名称直接入库。全程无 `HtmlUtils.htmlEscape`、无 XSS 过滤，存储层也不清洗。
- **渲染层不转义**：列表/详情页把字段原样输出到 HTML（部门管理页电话字段、用户管理表单回填、便签标题、文件夹名），输入中的 `"><script>` 或 `<img onerror>` 在浏览器解析为标签并执行。
- **为什么多处成立**：这些控制器/模板遵循同一项目风格，没有统一输出编码与输入过滤；只要任一页面被管理员打开即触发，属于系统性缺陷而非单点。
- **危害**：管理员会话下可读取/操作后台（添加管理员、越权流程、导出数据），也可通过 CSRF Token 同源读取组合完成敏感操作；便签/文件夹名等字段在多名用户共享视图中展示，传播面大。

## 触发条件

- 任意登录职工账号（部门/用户编辑可能需相应权限；便签、文件管理普通职工即可）。
- 目标页面未启用 CSP 且模板不对输出做转义（默认如此）。
- 受害者（常为管理员）浏览含 payload 的列表/详情页。

## 利用步骤

1. 部门管理 → 添加/编辑部门：电话填 `x"><script>alert("XSS")</script>`，保存后列表页弹框（原文实测）。
2. 用户管理 → 编辑用户：用户名、电话、真实姓名、地址、学历、毕业院校、身份证、银行账号、工资等字段全部填 `><script>alert("XSS")</script>`，保存后回显触发。
3. 用户面板 → 写便签（或笔记管理 → 新建笔记）：便签标题填 `111"><script>alert("XSS")</script>`（正文同理 `concent=1"><script>...</script>`），保存后用户面板便签列表弹框（原文实测）；笔记管理新建笔记时标题 `<script>` 也原样入库并在列表回显。
4. 文件管理 → 新建文件夹：名称填 `<img src=1 onerror=alert(1) />`，列表渲染即弹框。
5. 将触发页面链接投递给管理员（或等待管理员浏览），脚本以管理员身份执行；可配合同源脚本读取 CSRF Token 后自动提交管理操作。

## PoC

```text
# 部门添加（原文实测：电话字段弹框）
POST /deptedit HTTP/1.1
Content-Type: application/x-www-form-urlencoded

deptName=中文&deptTel=x"><script>alert("XSS")</script>&deptFax=x"><script>alert("XSS")</script>&deptAddress=x"><script>alert("XSS")</script>&xg=add

# 便签保存（原文实测：标题弹框）
POST /writep HTTP/1.1
Content-Type: application/x-www-form-urlencoded

notepaperId=<id>&title=111"><script>alert("XSS")</script>&concent=1"><script>alert("XSS")</script>

# 文件管理新建文件夹（原文未给出抓包，字段名以实际表单为准）
folderName=<img src=1 onerror=alert(1) />
```

## 变体与关联

- 变体：`<svg onload>`、`<img src=x onerror>` 等绕过不同标签上下文；`"><` 用于闭合已有的属性/文本节点。
- 关联：[[web-generic-xss-admin-blind-stored-registration]]（后台盲打存储型）、[[web-generic-xss-admin-session-csrf-file-upload-edit-rce]]（同源脚本结合 CSRF Token 操作后台）；同文章的 CSRF 便签卡（[[web-generic-csrf-oasys-writep-notepaper-no-token]]）可与之组合。
- 边界：部分页面可能仅管理员可见，传播面取决于功能点；需要受害者访问。

## 检测与防御

- 所有输出到 HTML 的字段做上下文相关编码（Thymeleaf/Freemarker 默认转义、JSP 用 c:out），禁止 `innerHTML`/原样拼接。
- 输入侧对富文本做白名单净化（如 OWASP AntiSamy）；非富文本字段拒绝 `<`/`>`/引号。
- 部署 CSP；会话 Cookie 加 HttpOnly；管理员操作加二次确认。
