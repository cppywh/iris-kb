---
id: web-generic-file-inclusion-clearcache-array-item-traversal-deldir
title: 后台清除缓存 clearCache[] 元素未过滤：相对 runtime 拼接后 delFile 递归删除任意文件与目录
type: scenario
domain: web
path: web/generic/file-inclusion
technique: clearcache-array-item-traversal-recursive-delete
aliases:
- clearCache 路径穿越
- 清除缓存任意文件删除
- delFile 递归删除
- clearCache[]=../s.txt
- 后台缓存接口穿越
tags:
- php
- path-traversal
- arbitrary-file-delete
- arbitrary-directory-delete
- clear-cache
- cms
- backend
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V841
  verified_at: '2026-11-16T03:22:09+08:00'
  notes: 已对照原文与图06-07核对：clearCache() 取 I('post.clearCache',[])，对每个元素在 foreach($apps) 中拼 $runtime.$app.'/'. 后 delFile($path,true)，图07 实测 clearCache[]=../s.txt 返回 code:1。卡内 delFile 递归语义与『删除生效』为源码推断加成功响应，原文未展示删除前后文件对比。dedup 除自身外均 related/new，非同链。原文未标注受影响版本，未设置 affected_versions。
---

## 一句话结论

后台「清除缓存」接口把 POST 的 `clearCache[]` 数组元素逐个拼进 `runtime/<应用名>/<元素>` 后交给 `delFile($path, true)` 递归删除，元素完全没有过滤 `../`；提交 `clearCache[]=../s.txt` 即可跳出应用目录删除文件，多级 `../` 可删除 `runtime` 之外、Web 进程有权限删除的任意文件或目录。

## 原理

- **参数形态**：前端菜单以 `args="clearCache=all"` 触发接口，后端用 `I('post.clearCache', [])` 接收，攻击者可自行提交数组 `clearCache[]=...`，数组元素不受前端约束。
- **拼接与删除**：`clearCache($clears)` 中，对非 `cache`/`log` 的每个元素 `$item`，遍历配置里的应用列表 `$apps`，执行 `$path = $runtime . $app . DIRECTORY_SEPARATOR . $item` 后 `delFile($path, true)`；`$runtime` 为站点根下的 `runtime/`。`delFile` 第二个参数为真表示递归删除，遇到目录会连同子文件一起删。
- **穿越成立的原因**：`$item` 直接拼接，未做 `basename`、`realpath` 或 `..` 过滤。`../s.txt` 使路径解析到 `runtime/<app>/../s.txt`，即 `runtime/s.txt`；`../../config/config.php` 可继续跳出到站点根之外。拼接后的路径先经过文件系统解析再删除，因此 `..` 生效。
- **为什么值得单列**：该接口是「删除」型 sink，且通过数组参数和循环拼路径实现，容易在代码审计中被漏掉；删除范围取决于 Web 进程权限，可删除安装锁文件、配置文件、其它应用数据，造成业务异常或迫使重装（重装流程可能带来新的攻击面）。
- **边界**：需要后台会话；目标路径存在且 Web 进程可写/可删；`delFile` 是否递归取决于实现，本例为递归删除并带 `true`。

## 触发条件

- 已获得后台管理员会话（清除缓存通常位于系统管理菜单）。
- 接口接收数组型 `clearCache`/`clears` 参数并把元素直接拼路径交给删除函数，未做 `..` 过滤与路径归一化。
- Web 进程对目标文件/目录有删除权限；目标存在。

## 利用步骤

1. 登录后台，在「系统管理/工具」中找到清除缓存菜单，抓取请求：通常为 `POST /admin/System/clearCache.html`，参数形如 `clearCache=all`。
2. 将参数改为数组元素穿越：`clearCache[]=../s.txt`，观察响应是否为操作成功。
3. 确认删除生效后（可在可恢复环境先建测试文件），按目标调整 `../` 层级与路径，删除配置、锁文件或目录；对目录名传入即可递归删除（如 `clearCache[]=../../some_dir`）。
4. 删除关键文件前评估业务影响并准备恢复手段；测试完成后恢复环境。

## PoC

```http
POST /index.php/admin/System/clearCache.html HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<admin session>; think_lang=zh-cn

clearCache[]=../s.txt
```

响应示例（操作成功）：

```json
{"code":1,"msg":"操作成功","data":"","url":"","wait":3}
```

删除目标为 `runtime/<应用名>/../s.txt`，即 `runtime` 目录下的 `s.txt`；把元素改成更多层 `../` 与目标路径即可删除任意文件或目录。

## 变体与关联

- 其它后台删除接口的可控 id/path 拼接案例见 [[web-generic-file-inclusion-mydecms-delete-path-ids-traversal]]；备份管理删除目录见 [[web-generic-file-inclusion-backup-param-download-delete-traversal]]；lmxcms 记录 id 与路径拼接 unlink 见 [[web-generic-file-inclusion-lmxcms-file-delete-fid-path-unlink]]。
- 若接口对元素做了 `basename()`，可尝试数组嵌套、编码后的 `..`、绝对路径等变体，需以源码为准。

## 检测与防御

- **删除前校验**：将用户输入解析为绝对路径后 `realpath()` 并校验必须以允许的 runtime 子目录为前缀；拒绝 `..`、绝对路径与空元素。
- **接口设计**：清除缓存只接受固定枚举（如 `cache`、`log`、`temp`）的白名单值，不把用户字符串参与路径拼接。
- **权限与备份**：后台删除功能限最小权限角色；关键目录与文件系统快照/备份，防止误删不可恢复。
- **检测**：请求参数出现 `clearCache[]` 且值含 `../`、`..%2f`、绝对路径时告警；监控 runtime 目录外文件的非预期删除。
