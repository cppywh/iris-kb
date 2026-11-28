---
id: web-php-rce-ourphpcms-template-editor-system-tag
title: OurPHPCMS 后台在线模板编辑 `{system('whoami')}` 标签代码执行：ourphp_filebox.php 改模板 + 前台渲染触发 getshell
type: scenario
domain: web
path: web/php/rce
technique: ourphpcms-template-editor-system-tag-rce
aliases:
- OurPHPCMS 模板getshell
- ourphp_filebox 在线模板编辑
- 模板标签 system 执行
- '{system(''whoami'')}'
- CMS 后台模板 RCE
tags:
- php
- rce
- template
- cms
- admin
- source-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: v3.9.0 (20211202)
verification:
  verified_by: verifier-V716
  verified_at: '2026-11-14T01:38:40+08:00'
  notes: 已对照原文与 filebox 编辑器截图核对 path 可控改模板及 {system} 标签写法；原文无命令回显截图，实际渲染执行需同版本复核（卡内已标 medium）。
---

## 一句话结论

OurPHPCMS 后台「全局 → 在线模板编辑」通过 `/client/manage/ourphp_filebox.php?path=../../templates/<模板>/...` 直接编辑模板文件源码；模板引擎会把 `{...}` 形式的标签在渲染时求值，把 `{system('whoami')}` 插入任意会被前台渲染的模板并保存后，访问对应前台页面即以 Web 进程权限执行系统命令。

## 原理

- **后台模板编辑器**：`ourphp_filebox.php` 接收 `path` 参数（可含 `../../templates/...` 相对路径），把目标模板文件内容读入编辑框，点击「保存代码」写回。文中编辑器 URL 形如 `http://127.0.0.1/client/manage/ourphp_filebox.php?path=../../templates/user/...`，页面上方为模板源码（HTML + `{...}` 标签），右侧有「保存代码」按钮。
- **模板标签求值**：OurPHPCMS 的模板语法允许 `{函数(参数)}` 形式的标签（类似 Smarty 函数标签），引擎在编译/渲染模板时解析标签并调用对应 PHP 函数。标签白名单没有排除 `system` 这类危险函数，因此 `{system('whoami')}` 会被当作合法标签执行。
- **为什么在后台编辑器里放 payload**：模板编辑器本是给管理员改皮肤的功能；攻击者取得后台权限后，不必上传新文件或找文件写漏洞，只要在一个会被前台访问的模板（如 user 会员中心模板）里插入标签并保存，即可在正常页面渲染时触发代码执行。模板文件常位于 `templates/<default|user|wap>/...html`，前台访问即编译/渲染。
- **为什么算 getshell**：`system()` 以 PHP/Web 进程身份执行命令；结合模板编辑器的持久化特性，可写入一句话或反弹 shell 代码，进一步落独立 webshell。文中以 `{system('whoami')}` 作为验证 payload 并称保存后前台可见效果，但截图未展示命令回显。
- **边界**：需要后台管理员会话；`ourphp_filebox.php` 的 `path` 若被限制在模板目录内仍可编辑模板，不影响利用；模板引擎若升级为纯变量替换、或禁用函数标签，则失效。

## 触发条件

- 攻击者拥有 OurPHPCMS 后台管理员权限。
- `/client/manage/ourphp_filebox.php` 在线模板编辑功能开启，`path` 可控且能写入 `templates/` 下的模板文件。
- 被编辑的模板会由前台正常渲染（如 user/wap 模板），且模板引擎支持函数标签求值。
- Web 用户对模板目录有写权限（后台功能默认要求）。

## 利用步骤

1. 登录后台，进入「全局 → 在线模板编辑」，选择 `user`（或 `default`/`wap`）模板下的一个会被前台渲染的 HTML 文件。
2. 在编辑器源码中插入 `{system('whoami')}`（可放在任意 HTML 位置，标签会被引擎解析），点击「保存代码」。
3. 访问对应的前台页面（如会员中心 `/client/user/`），触发模板渲染，观察 `whoami` 输出；也可替换为 `{system($_POST[cmd])}` 或写文件/反弹 shell 的标签。
4. 若标签被过滤，尝试大小写/空格/其他函数标签变体（需按模板引擎实际语法实测）。

## PoC

```text
后台 URL:
GET /client/manage/ourphp_filebox.php?path=../../templates/user/<模板文件>.html

编辑内容（插入一行）:
{system('whoami')}

保存后访问前台对应页面，页面输出 Web 进程用户（如 www-data / apache）。
```

说明：文中给出了在线模板编辑页面截图（模板源码中插入 `{system('whoami')}`、右侧「保存代码」）并称保存后即可看到效果；原文未给出完整模板文件路径与命令回显截图细节，故本卡 confidence 定为 medium，实际利用需在相同版本环境确认模板语法与渲染路径。

## 变体与关联

- [[web-php-rce-zzzcms-admin-template-assert-webshell]]：ZzzCMS 后台模板管理写入 `{if:assert(...)}` 的同类「后台模板编辑 → PHP 代码执行」链。
- [[web-generic-ssti-maccms-ifex-template-tag-eval-injection]]：MacCMS 自研模板标签 `{if-标志:...}` 经 `eval` 求值的模板注入。
- 变体：标签可换成 `{phpinfo()}`、`{system($_GET[c])}` 等；也可把模板改成一句话 `<?php ... ?>`（若编辑器允许原生 PHP 标签）或写独立 webshell。
- 边界：需后台权限；模板引擎的标签白名单/编译缓存可能影响触发（需清缓存）；不同版本 OurPHPCMS 的标签语法可能变化。

## 检测与防御

- 检测：`ourphp_filebox.php` 的 `path` 参数含 `../` 或指向 `templates/` 之外；保存内容中出现 `{system(`、`{exec(`、`{assert(`、`<?php` 等危险标签/代码。
- 检测：模板目录文件被修改后前台出现命令执行输出或异常子进程（whoami、id、curl 等）。
- 防御：后台模板编辑器仅允许编辑模板目录内白名单文件并做路径规范化；模板引擎使用标签白名单，禁止 `system`/`exec`/`assert`/`eval` 等函数标签；模板目录对 Web 进程只读（后台保存走受控发布流程）；后台启用二次认证与操作审计。
- 响应：还原被篡改模板、清理编译缓存、排查后台账号与会话、检查是否已写入独立 webshell 并轮换凭据。
