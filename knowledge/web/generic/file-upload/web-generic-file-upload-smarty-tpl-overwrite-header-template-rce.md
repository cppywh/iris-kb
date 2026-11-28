---
id: web-generic-file-upload-smarty-tpl-overwrite-header-template-rce
title: 上传黑名单漏 .tpl：覆盖 Smarty demo 的 header.tpl 写入 {phpinfo()} 模板标签，首页渲染即执行
type: scenario
domain: web
path: web/generic/file-upload
technique: smarty-tpl-upload-overwrite-template-tag-rce
aliases:
- Smarty 模板文件上传覆盖
- .tpl 上传 RCE
- 模板引擎 demo 上传 getshell
- header.tpl 覆盖
- 黑名单漏模板后缀
tags:
- php
- smarty
- file-upload
- template
- arbitrary-file-write
- rce
- blacklist-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T12:50:22+08:00'
  notes: 已对照原文10090第10题及img/24/25核对：上传页含 file 与 path 字段（保存路径默认 ./upload/），后端黑名单拦截 php/Apache 配置后缀，上传 header.tpl 内容 {phpinfo()}、path=templates/ 覆盖模板，再访问首页渲染执行 phpinfo 取环境变量 flag，与原文 PoC 一致。dedup 最高候选为 OTCMS Smarty 后台模板卡与主题预览 tpl 覆盖卡（related），入口与 sink 不同，非同一链；dup-scan 未涉及。CTF 题无软件版本，未设 affected_versions；原文未提 CVE。未验证点：PoC 未在本机复现。
---

## 一句话结论

上传接口若只按扩展名黑名单拦截 php、Apache 配置等可执行后缀，却允许 `.tpl`、`.twig`、`.ftl` 等模板后缀，且目标目录里存在会被服务端渲染的模板文件，就可上传同名模板覆盖原文件；模板内容里的模板引擎标签（如 Smarty 的 `{phpinfo()}`）在下次页面渲染时被编译执行，形成代码执行。

## 原理

- 题目的上传点提供文件名与保存路径两个字段，后端对文件名做严格后缀黑名单，阻止上传 `.php` 与 Apache 配置文件；但黑名单没有覆盖 `.tpl` 模板后缀，且保存路径参数直接决定落盘目录（示例传 `templates/`）。
- 应用使用 Smarty 模板引擎的 demo 项目，首页固定渲染 `templates/header.tpl` 等模板文件。上传同名 `header.tpl` 后原模板被覆盖。
- Smarty 在渲染模板时会把 `{...}` 标签编译进模板编译产物；demo 未注册同名插件、也未启用限制任意 PHP 函数调用的安全策略时，`{phpinfo()}` 这类标签会按 PHP 函数调用编译执行。再次访问首页触发编译渲染，执行 `phpinfo` 并回显环境变量中的 flag。
- 为什么成立：模板文件等价于服务端代码，上传覆盖模板等于可控代码写入；黑名单式上传校验只考虑"可被 Web 直接访问的脚本后缀"，忽略了"被模板引擎解析的模板后缀"这一条代码执行路径。

## 触发条件

- 上传接口后缀校验为黑名单且不包含 `.tpl`（或目标模板引擎对应后缀）；
- 上传可控制保存目录，或上传目录本身就在模板目录内；
- 存在会被应用渲染的模板文件，且攻击者能上传同名文件覆盖；
- 模板引擎允许在模板标签中直接调用 PHP 函数（未启用安全策略/未注册插件拦截时）。

## 利用步骤

1. 访问首页，从页面特征（如 `Welcome To Smarty!` 示例文案、`{$Name}` 变量输出）识别 Smarty demo 项目。
2. 找到上传点，确认表单包含文件字段 `file` 与路径字段 `path`；尝试上传 `.php` 确认被黑名单拦截。
3. 将文件字段文件名改为要覆盖的模板名 `header.tpl`，内容写 `{phpinfo()}`，`path` 传 `templates/`，提交 multipart 请求。
4. 重新访问首页，模板被渲染，`phpinfo()` 输出中出现环境变量 flag。
5. 若目标函数被禁用，可换用其他未被禁用的 PHP 函数或模板引擎原生调用方式执行命令。

## PoC

```
POST / HTTP/1.1
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="file"; filename="header.tpl"
Content-Type: application/octet-stream

{phpinfo()}
------boundary
Content-Disposition: form-data; name="path"

templates/
------boundary--
```

上传后访问 `GET /`，页面渲染 `header.tpl` 并执行 `phpinfo()`。

## 变体与关联

- 同一思路可换模板后缀：Twig `.twig`、FreeMarker `.ftl`、Velocity `.vm`、Smarty `.tpl`；只要黑名单漏掉且目录内模板会被渲染即可。
- 若上传目录不在模板目录，可结合路径穿越（`path=../templates/` 或文件名带 `../`）把文件写到模板目录。
- 与库内通过路径穿越覆盖 Velocity 模板的 Traccar 卡（web-generic-file-upload-traccar-path-traversal-template-overwrite-rce）同类：入口都是"任意文件写"，差异在本卡是黑名单漏模板后缀而非路径穿越。

## 检测与防御

- 上传校验改为白名单，并显式拒绝模板后缀（`.tpl`、`.twig`、`.ftl`、`.vm` 等）；保存目录固定且不可由请求参数控制。
- 模板目录与上传目录分离，模板文件不可通过上传接口写入；模板引擎启用安全策略，禁止模板标签直接调用任意 PHP 函数。
- 检测：审计上传接口对模板后缀的请求、模板目录文件的异动（内容含 `{php`、`{system`、`{phpinfo` 等标签），以及上传后首页渲染出现函数执行输出的异常。
