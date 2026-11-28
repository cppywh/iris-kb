---
id: web-generic-xss-csp-nonce-incomplete-script-duplicate-attr
title: CSP nonce 窃取：注入不完整 <script 标签把后续合法脚本的 nonce 变成自己的属性（Chrome 用同名属性规避解析报错）
type: scenario
domain: web
path: web/generic/xss
technique: csp-nonce-incomplete-script-tag-attribute-steal
aliases:
- 不完整 script 标签绕过 nonce
- nonce 窃取
- 同名属性绕过 CSP
- script 标签未闭合 CSP 绕过
- 属性名吞标签
tags:
- xss
- csp
- nonce
- html-parser
- browser-quirk
- bypass
- chrome
- firefox
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V742
  verified_at: '2026-11-14T08:24:16+08:00'
  notes: 已对照原文『不完整script标签绕过nonce』小节与图11核对：页面 CSP script-src 'nonce-xxxxx'、注入点位于合法 <script nonce='xxxxx'> 上方，Firefox payload ?xss=<script src=data:text/plain,alert(1) 与 Chrome 重复属性变体 ?xss=123<script src="data:text/plain,alert(1)" a=123 a= 均与原文一致；图11 显示弹窗 1，证明 nonce 被攻击者标签继承。原理对标签解析状态机、第二个同名属性及其值被忽略（<script 被吞为属性值）的解释与原文一致。原文未标注浏览器版本（Firefox 可执行、Chrome 需变体），不设 affected_versions；dedup 候选均为 JSONP/CSP 其他绕过（new），无同链。未验证点：未在 Firefox/Chrome 复现；frontmatter 无 sources/source_url（来源 xz.aliyun.com/news/11816）。
---

## 一句话结论

当 CSP `script-src` 只信任 nonce、页面在注入点下方存在 `<script nonce='xxxxx'>` 且两者之间没有其他标签时，攻击者注入一个不完整的 `<script src=...`（不闭合 `>`），浏览器会一直处于“标签开始”状态并把后续文本当作属性解析——于是原合法脚本的 `nonce` 属性被解析到攻击者的 script 标签上，攻击者的脚本凭这个 nonce 被执行；Chrome 下再用重复属性名（`a=123 a=`）让解析器忽略多余的 `<script` 片段，避免报错。

## 原理

- **浏览器标签解析状态机**：遇到 `<` 进入“标签开始状态”，在遇到 `>` 之前，其中内容都被当作标签名/属性名/属性值处理。如果攻击者注入 `<script src=data:text/plain,alert(1)` 但没有闭合 `>`，解析器会继续把下一行的 `<script nonce='xxxxx'>` 当作这个未闭合标签的属性：`<script` 变成属性名（解析错误但被容忍），`nonce='xxxxx'` 成为该标签的 `nonce` 属性，最后的 `>` 才关闭攻击者的标签。
- 结果：攻击者的标签同时拥有可控 `src` 和页面合法的 `nonce`。CSP 对 nonce 的校验只看标签属性，不看脚本来源，因此攻击者脚本被放行；原页面中的合法脚本标签则被“吞掉”成为属性。
- **Chrome 的差异**：Chrome 对上述属性名中出现 `<` 的解析更严格，直接用 Firefox 的 payload 会报错不执行。文章用“重复属性名”技巧适配：`a=123 a=` 两个同名 `a`，浏览器忽略第二个属性及其值（值从 `=` 后开始，浏览器把紧随的 `<script` 当作被忽略的值），从而继续把后面的 `nonce='xxxxx'` 解析为攻击者标签的属性；同名属性被忽略是 HTML 解析规范的行为。
- **成立前提**：注入点在合法 nonce 脚本上方、两者之间没有其他标签/文本打断解析；`script-src` 仅按 nonce 放行；攻击者脚本能被浏览器执行（data: 脚本的 MIME 检查与浏览器版本有关，必要时改用可执行 MIME 或外链）。

## 触发条件

- CSP `script-src` 使用 `'nonce-...'`（没有 `'unsafe-inline'` 之外的宽松来源）。
- 页面注入点在 `<script nonce='xxxxx'>` 之前，且中间没有其他标签。
- 攻击者能控制注入内容（反射/存储 XSS）。
- 目标浏览器对未闭合标签/重复属性的解析与文章一致（Firefox 直接 payload；Chrome 用重复属性变体）。

## 利用步骤

1. 观察页面 CSP 与 HTML：确认 `script-src 'nonce-xxxxx'`，找到注入点与下方合法 nonce 脚本的相对位置。
2. Firefox 路线：注入 `<script src=data:text/plain,alert(1)`（故意不闭合 `>`），让下一行合法脚本的 nonce 成为本标签属性。
3. Chrome 路线：注入 `123<script src="data:text/plain,alert(1)" a=123 a=`，用重复属性名让解析器忽略多余的 `<script` 片段并保留 nonce 归属。
4. 观察弹窗/网络请求确认执行；把 src 换成回传 Cookie 的恶意脚本。
5. 若 data: MIME 受限，改为可执行 MIME 或同源可控资源地址（nonce 仍会放行）。

## PoC

页面（文章示例）：

```php
<?php header("X-XSS-Protection:0");?>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'nonce-xxxxx'">
<?php echo $_GET['xss']?>
<script nonce='xxxxx'>
  //do some thing
</script>
```

Firefox 可直接执行：

```text
?xss=<script src=data:text/plain,alert(1)
```

Chrome 适配（重复属性）：

```text
?xss=123<script src="data:text/plain,alert(1)" a=123 a=
```

文章截图（img/11）显示注入后在页面中成功弹窗 `1`，证明 nonce 被攻击者标签继承。

## 变体与关联

- base-uri 劫持相对路径脚本（`web-generic-xss-csp-nonce-base-uri-relative-script`）是另一类 nonce 绕过：不改解析、改加载源。
- 若 CSP 允许站内上传 JS/JSONP，可走 `web-generic-xss-csp-self-uploaded-js-same-origin-script`、`web-generic-xss-csp-self-jsonp-callback-bypass`。
- 同名属性忽略也可用于其它“吞标签/吞引号”式注入，属 HTML 解析器行为利用。

## 检测与防御

- CSP 除 nonce 外配置 `strict-dynamic` 并限制 `object-src`/`base-uri`；对 nonce 脚本使用固定路径与外链校验，避免“nonce 属性可被解析器挪动”的页面结构。
- 保持模板输出转义，尤其避免在合法 `<script nonce>` 之前输出未转义的用户内容；对 `<` 做编码可阻断未闭合标签解析。
- 监控 CSP report 中带 nonce 但来源异常的脚本加载；关注响应中出现未闭合 `<script` 的注入。
- 升级浏览器/依赖，但该技巧依赖解析器规范行为，浏览器升级不能作为主要防御。
