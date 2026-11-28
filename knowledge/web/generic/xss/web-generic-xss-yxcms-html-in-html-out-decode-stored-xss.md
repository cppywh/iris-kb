---
id: web-generic-xss-yxcms-html-in-html-out-decode-stored-xss
title: YXcms 自定义表单输入 html_in 实体化、后台编辑页 html_out 再解码：留言内容存储型 XSS 进管理员后台
type: scenario
domain: web
path: web/generic/xss
technique: yxcms-htmlspecialchars-entity-encode-decode-stored-xss
aliases:
- YXcms 前台 XSS
- YXcms 存储型 XSS
- htmlspecialchars_decode 输出解码 XSS
- html_out 过滤失效
- html_in html_out
- svg onload 留言板 XSS
tags:
- php
- xss
- stored-xss
- cms
- yxcms
- htmlspecialchars
- htmlspecialchars-decode
- filter-bypass
- source-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V840
  verified_at: '2026-11-16T01:38:47+08:00'
  notes: 已对照原文与16张图核对：html_in(RemoveXSS+htmlspecialchars)入库实体串与原文一致（图02提交、入库值 &lt;svg/on&lt;x&gt;load=alert(1)&gt;）；后台 extendfieldController::mesedit 仅 case3 用 html_out(htmlspecialchars_decode+stripslashes)，图03管理员编辑页弹窗 alert 1 佐证；触发条件已标注 RemoveXSS 变形后依赖编辑器/浏览器、confidence medium 合理。未验证点：未本地复现；frontmatter 无 sources/source_url。
---

## 一句话结论

YXcms 的自定义表单（留言本等）在前台提交时用 `html_in()` 对字段做 `htmlspecialchars` 实体编码，但管理后台编辑留言的 `extendfield/mesedit` 页面对 `type=3`（编辑器）字段输出时调用 `html_out()`，其中 `htmlspecialchars_decode()` + `stripslashes()` 会把实体重新解码回 `<`/`>`/引号；攻击者在留言内容里提交 `<svg/onload=alert(1)>`，入库为实体串，管理员打开该条留言的编辑页时实体被还原成 HTML 并在后台上下文执行，形成存储型 XSS。

## 原理

- **输入侧**：`protected/include/lib/common.function.php` 的 `html_in($str,$filter)` 在 `$filter=true` 时先 `RemoveXSS()`（把 `onload` 等事件词替换为 `on<x>load` 一类形式、替换危险标签），再 `htmlspecialchars()` 把 `<`、`>`、`&`、引号转成 HTML 实体，并 `addslashes()`。前台自定义表单 `columnController::extend()` 对非数组字段调用 `html_in($_POST[...],true)`，因此浏览器提交的原始标签只能以实体形式入库。
- **输出侧**：后台 `protected/apps/admin/controller/extendfieldController.php` 的 `mesedit()` 把表单字段拼进编辑页；`case 3`（文本编辑器）使用 `html_out($info[...])`，而 `html_out()` 依次执行 `htmlspecialchars_decode()`（把 `&lt;`/`&gt;`/`&quot;` 还原成 `<`/`>`/`"`）和 `stripslashes()`，把入库时的实体编码完全撤销。其它 `case`（text/textarea/select）直接输出实体串，浏览器只当文本显示。
- **为什么成立**：安全编码必须在「输出到 HTML 上下文」时做，且只能做一次；这里在输入端做了 `htmlspecialchars`，又在输出端主动解码，等于把输入过滤还原掉，标签重新变成可解析的 HTML。`RemoveXSS` 虽然对事件词做了变形，但文章实测提交 `<svg/onload=alert(1)>` 后，管理员端编辑页仍弹窗（入库值为 `&lt;svg/on&lt;x&gt;load=alert(1)&gt;`），说明 `htmlspecialchars_decode` 后的编辑器渲染语境使该变形仍被浏览器当作可执行标记处理——这一点依赖具体编辑器/浏览器解析，卡片按原文复现结果记录，利用前需在目标环境验证。
- **攻击面**：自定义表单栏目（`columnController` 中 `type=6` 表单）前台可匿名提交；留言/表单数据进入后台「拓展应用 → 独立表内容」管理，管理员点开编辑即触发。属于打管理员的存储型 XSS，可配合后台功能（模板文件写入、SQL 执行等）转 RCE。

## 触发条件

- YXcms 站点存在自定义表单（留言本/表单栏目）且允许前台提交，提交内容进入后台独立表管理；
- 目标表单字段类型为 `type=3`（编辑器/富文本），后台 `mesedit` 用 `html_out` 输出；
- 管理员会打开该条记录的编辑页（后台列表/待审核流程）；
- 具体 payload 能否执行取决于 `RemoveXSS` 变形后字符串在目标编辑器（如 UEditor/kindeditor）与浏览器中的解析，原文在其实验环境已弹窗。

## 利用步骤

1. 找到前台自定义表单页面（文章示例为「留言本」），填写其余必填字段并通过验证码；
2. 在留言内容字段提交 `<svg/onload=alert(1)>`（或其它标签型 payload）；
3. 数据入库后，等待管理员在后台「独立表信息编辑」打开该条记录；
4. 管理员浏览器解析被 `html_out` 解码后的内容，脚本在后台域执行；可进一步构造读取后台页面 token、调用后台接口的 payload。

## PoC

```http
POST /index.php?r=default/column/index&col=<表单栏目 ename> HTTP/1.1
Content-Type: application/x-www-form-urlencoded

<表单字段...>&checkcode=<验证码>&<留言内容字段>=<svg/onload=alert(1)>
```

文章实测最小 payload 为 `<svg/onload=alert(1)>`；入库值形如 `&lt;svg/on&lt;x&gt;load=alert(1)&gt;`，后台编辑页触发 `alert(1)`。原文未给出可绕过验证码的自动化脚本；验证码与会话绑定，需按目标表单字段名调整参数。

## 变体与关联

- **任意 `htmlspecialchars` + `htmlspecialchars_decode` 组合**：凡是「入库前实体化、展示/导出前解码」的功能都可复现，如 CMS 模板编辑、配置写入、日志查看；CmsEasy 后台第三方代码写入 PHP 即同类「先解码后落盘」问题（[[web-php-rce-cmseasy-thirdparty-header-footer-write-php]]）。
- **后台 XSS 转 RCE**：YXcms 后台本身提供模板文件写入（见 [[web-php-rce-yxcms-default-admin-template-file-webshell]]），XSS 可直接代管理员调用该功能写 WebShell。

## 检测与防御

- 不要对同一数据同时做「输入端 `htmlspecialchars` + 输出端 `htmlspecialchars_decode`」；输出编码应在最终 HTML 上下文一次性完成（按元素/属性/JS 分别编码）。
- 富文本内容使用白名单 HTML 净化（如 HTMLPurifier）并在服务端存储净化后的结果；管理后台编辑页输出富文本前同样做白名单校验。
- 后台管理页设置 CSP、敏感操作二次确认，降低 XSS 直接转后台操作的风险；验证码/CSRF token 不能替代输出编码。
