---
id: web-generic-file-upload-upload-path-discovery-traversal-timestamp
title: 上传后无路径回显时的定位：用目录遍历列出上传目录并按文件时间戳比对，找出刚上传的 ASP/ASPX 木马
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-path-discovery-traversal-timestamp
aliases:
- 上传路径定位
- 目录遍历找上传目录
- 时间戳比对找木马
- 上传 500 但已落地
- 随机文件名上传定位
tags:
- web
- file-upload
- directory-traversal
- webshell
- aspx
- iis
- path-discovery
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:56:35+08:00'
  notes: 已对照原文与16图核对：img01 目录列表显示 db7e76ea...13.asp(2022/4/22 20:13)、de83dc9d...02.asp(16:35)、f893c5d9...8f.asp(4/23 0:01) 三个 .asp 及大小，与卡片 PoC 完全一致；原文流程（头像上传改 asp 后缀、响应 500 但落地、目录遍历+时间比对、蚁剑连接）与卡片一致。目录名 /upload 等为卡片给出的常见示例而非原文固定路径，措辞已作示例化。img08 为无关表情包（已读并确认与内容无关）。原文无版本，未设 affected_versions。dedup：与 aspnet 头像改 aspx、get 接口回显路径、文件名截断/双文件等卡机制不同（本卡聚焦路径未知时定位），新增成立。未实机复现。
---

## 一句话结论

当头像上传改后缀为 `.asp`/`.aspx` 后服务端返回 500 且不回显文件路径、文件名又被随机化时，不代表上传失败——文件往往已先写入磁盘；此时可利用站点另一处目录遍历/目录列表漏洞列出上传目录，按文件修改时间与本次上传时刻比对，挑出最新且扩展名匹配的文件，访问 URL 即执行，再用蚁剑等客户端连接。

## 原理

- **响应与副作用不一致**：许多上传实现先 `SaveAs`/`File.Copy` 落盘，再执行后续处理（缩略图、入库、移动）；后续步骤抛异常时页面返回 500/错误页，但文件已经写完。因此"上传失败"只能说明流程失败，不能说明文件不存在。
- **路径不可见的两个原因**：响应不回显保存路径；保存时把文件名改写为随机名（GUID、时间戳、哈希）。攻击者知道文件"大概在某个 upload 目录"，但不知道具体文件名。
- **目录遍历补齐目录树**：站点常同时存在目录浏览（IIS Directory Browsing）、路径穿越读取、列目录接口等缺陷；利用它列出 `/upload`、`/files`、`/static/upload` 等目录，就能看到目录下的所有文件及其时间戳（原文截图列出多个 `.asp` 文件及 `2022/4/22 20:13`、`16:35`、`4/23 0:01` 等修改时间）。
- **时间戳比对定位本次文件**：记录上传请求的时刻（结合响应 `Date` 头估算服务器时间与时区），在目录列表中找修改时间最接近、且扩展名/大小符合上传内容的文件；历史文件的时间差通常明显。
- **落地即可执行**：上传目录位于 Web 根内，IIS 将 `.asp`/`.aspx` 映射到脚本引擎，访问该 URL 即编译执行；随后可用蚁剑/冰蝎连接。
- **为什么成立**：攻击者只需要"目录可枚举 + 时间可观测 + 文件可访问"三个条件，就能在路径未知的情况下完成定位；上传点是否返回路径不再重要。

## 触发条件

- 上传接口存在扩展名绕过（如头像上传抓包改 `.asp`/`.aspx`），且异常响应下文件仍落地（见关联卡）。
- 存在可枚举上传目录的漏洞/配置：目录浏览、路径穿越列目录、备份/调试接口列出文件等。
- 服务器时间可估计（响应 Date 头、页面时间、与本地时间差）。
- 上传目录在 Web 可访问路径下且允许脚本解析。

## 利用步骤

1. 上传脚本木马：Burp 抓包把 `filename="x.png"` 改为 `x.asp`（或 `.aspx`），记录请求时间与响应（可能 500）。
2. 若响应没有路径，先用目录遍历/目录列表访问常见上传目录（`/upload`、`/files`、`/Files/Student`、`/static/upload` 等），按扩展名筛选脚本文件。
3. 对比修改时间：找与上传时刻最接近的文件；结合文件大小与上传内容大小二次确认，避免误连他人的样本。
4. 访问文件的 Web URL（如 `/upload/2022/4/22/<hash>.asp`），确认执行（页面输出预期内容或命令结果）。
5. 用蚁剑/冰蝎连接该 URL，继续提权/横向。

## PoC

```text
# 1) 上传（示例：头像接口，改后缀；响应可能 500 但文件已落地）
POST /user/avatar HTTP/1.1
Content-Type: multipart/form-data; boundary=x

--x
Content-Disposition: form-data; name="file"; filename="shell.asp"
Content-Type: image/png

<木马内容>
--x--

# 2) 目录遍历列出上传目录（示例）
GET /upload/ HTTP/1.1
Host: target
# 响应（原文截图）：
# 2022/4/22  20:13   3090    db7e76ea...13.asp
# 2022/4/22  16:35  101488  de83dc9d...02.asp
# 2022/4/23  00:01  101488  f893c5d9...8f.asp

# 3) 取与上传时刻最接近的文件，访问验证
GET /upload/db7e76ea...13.asp
```

## 变体与关联

- 上传响应报错但文件落地的原理见 [[web-generic-file-upload-aspnet-avatar-extension-aspx-webshell]]；本卡补充"路径未知时如何定位"。
- 另一种路径获取方式：上传成功后用 GET 请求同一资料接口从字段回显随机路径，见 [[web-generic-file-upload-get-endpoint-returns-upload-path]]。
- 目录穿越/列目录类入口可参考 [[web-generic-file-upload-docsys-uploaddoc-path-name-traversal-jsp]]、[[web-generic-file-upload-cmsv6-inspect-file-upload-folder-traversal]]。
- 若上传后文件名可预测（时间戳/原文件名），可直接构造 URL，无需遍历。

## 检测与防御

- 检测：同一来源在上传后短时间内大量访问上传目录/目录列表（爬取特征）；访问随机命名脚本文件的请求；上传接口 5xx 与文件创建事件同时出现。
- 防御：关闭目录浏览与路径穿越；上传目录移出 Web 根或禁止脚本解析；上传异常时删除已写文件并返回统一错误；文件名随机化的同时不要在目录中暴露可枚举列表；对上传目录做文件创建与访问审计。
