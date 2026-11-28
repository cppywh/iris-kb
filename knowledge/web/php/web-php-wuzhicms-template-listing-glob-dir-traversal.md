---
id: web-php-wuzhicms-template-listing-glob-dir-traversal
title: wuzhicms 后台模板管理 listing：dir 用「.....///」重组绕过 str_replace 黑名单，glob 列出服务器任意目录
type: scenario
domain: web
path: web/php
technique: wuzhicms-template-glob-single-replace-dir-traversal
aliases:
- wuzhicms 目录遍历
- 模板管理 glob 遍历
- 黑名单替换绕过
- '...../// 绕过路径过滤'
- TPL_ROOT 目录列举
tags:
- php
- wuzhicms
- path-traversal
- glob
- directory-listing
- admin
- cms
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V786
  verified_at: '2026-11-14T22:47:51+08:00'
  notes: 已对照原文61图与v4.1.0源码核对；原文实测4组payload列出C:\根目录；修正payload：「....//」经该过滤器只会变成「.」无法穿越，按原文正文与截图URL应为「.....///」（PHP7.3实测4组=../../../../）；过滤数组补第4项'.\'，%5C应为'//'
---

## 一句话结论

wuzhicms 后台模板管理控制器 `coreframe/app/template/admin/index.php` 的 `listing()` 把 `$_GET['dir']` 经 `str_replace(array('..\\','../','./','.\\'), '', $dir)` 黑名单过滤后直接拼进 `glob(TPL_ROOT.$dir.'/*')` 并渲染文件列表；过滤器按数组顺序逐个模式替换、不递归，`.....///` 先被删掉中间的 `../` 得到 `...//`、再被 `./` 删掉一点一斜杠后恰好重组出 `../`，4 组即上跳 4 级，原文实测列出服务器盘符根目录（C:\），泄露任意目录的文件名、修改时间与大小。

## 原理

- **代码路径**：模板管理类 `index extends WUZHI_admin` 的构造函数接收 `$GLOBALS['dir']`（GET 参数），先 `str_replace(array('..\\','../','./','.\\'), '', $dir)`，再 `str_ireplace(array('%2F','//'), '/', ...)`；`listing()` 中 `$lists = glob(TPL_ROOT.$dir.'/*')`，结果交给 `listing.tpl.php` 循环输出目录/文件名。
- **替换为什么无效**：`str_replace` 按数组顺序逐个模式替换，每个模式删除所有匹配但不递归。「`.....///`」（5 点 3 斜杠）中连续的 `../` 被删掉后剩下 `...//`；随后 `./` 又匹配到 `...//` 末尾的点与第一个斜杠，删掉后剩下 `../`——两步删除反而把穿越符组装了出来。用 `....//`（4 点 2 斜杠）则会被 `./` 继续吃成 `.`，无法穿越。
- **过滤顺序**：数组按 `..\\`、`../`、`./`、`.\\` 的顺序逐项替换；`.....///` 在 `../` 被删后得到 `...//`，再由 `./` 删除第三个点与第一个斜杠，剩余 `../`，最后 `//`→`/` 的替换不影响结果。
- **危害**：任意目录列举（信息泄露原语）：暴露 Web 根之外的源码目录、备份、配置文件名，为后续读取/写入/删除类漏洞提供路径情报；与同站其他文件类漏洞组合可放大影响。

## 触发条件

- 拥有 wuzhicms 后台会话（示例经 `_su=wuzhicms` 后台路由访问模板管理）。
- 模板管理功能存在（默认）。
- 目标目录对 Web 进程可读（`glob` 只列目录项，不读取文件内容）。

## 利用步骤

1. 进入后台「扩展模块 → 模板管理」或直接构造路由：
   `GET /index.php?m=template&f=index&v=listing&dir=.....///.....///.....///.....///&_su=wuzhicms`。
2. 观察页面「当前路径」与文件列表：4 组 `.....///` 从 `coreframe/templates/` 上跳 4 级到 Web 根/盘符根，原文列出 `C:\` 下的 `$RECYCLE.BIN`、`Program Files`、`phpstudy_pro` 等目录。
3. 按需调整 `.....///` 组数或用 `dir=.....///` 逐级浏览，定位敏感目录（备份、源码、上传目录、安装目录）。
4. 结合其他漏洞（文件写入/包含/删除、备份下载）进一步利用；目录名/时间戳也可用于指纹补充。

## PoC

```text
GET /index.php?m=template&f=index&v=listing&dir=.....///.....///.....///.....///&_su=wuzhicms HTTP/1.1
Host: target
Cookie: <管理员会话>
```

## 变体与关联

- 变体：混用 URL 编码（`%2E%2E%2F`）与反斜杠形式，探测不同过滤实现；`.....///` 的组数决定上跳层级（每组等价一个 `../`）。
- 关联：[[web-php-cmseasy-image-deleteimg-dir-traversal-file-delete]]（同属 PHP CMS 路径穿越，但 sink 是 unlink）；[[web-php-taocms-file-manager-arbitrary-read-write-delete]]（文件管理器类目录操作）。
- 边界：glob 只返回指定目录的一层条目，不递归；无读文件权限时仅泄露文件名/结构。

## 检测与防御

- `realpath()` 归一化后校验必须位于 `TPL_ROOT` 前缀内，拒绝任何 `..` 段（按分隔符拆分后拒绝 `..`，而不是字符串替换）。
- 模板管理只开放固定目录白名单；后台鉴权与操作审计。
- 升级/替换停止维护的 wuzhicms。
