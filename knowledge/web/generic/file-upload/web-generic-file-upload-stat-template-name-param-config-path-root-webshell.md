---
id: web-generic-file-upload-stat-template-name-param-config-path-root-webshell
title: ASP.NET 统计模板上传：name 参数把 xlsx 后缀替换为 aspx，后台系统参数把导出模版路径改为 Web 根后落 aspx WebShell
type: scenario
domain: web
path: web/generic/file-upload
technique: stat-template-name-extension-config-path-root-webshell
aliases:
- 报表模板上传 getshell
- 导出模板路径改为根目录
- name 参数替换后缀
- 统计报表设计 上传
- 资产管理平台 getshell
tags:
- aspnet
- iis
- file-upload
- config
- webshell
- post-auth
- aspx
cve: []
severity: high
confidence: medium
status: draft
created: '2026-11-16'
updated: '2026-11-16'
---

## 一句话结论

某资产管理业务支撑平台在后台「统计报表设计」的模板上传接口（`ReportDefineAction.ashx?method=UploadTemplate`）中，`name` 参数决定落盘模板的扩展名：把 `shell.xlsx` 改成 `shell.aspx` 后，服务端以模板显示名 + `.aspx` 落盘；默认存储目录 `/uploadfile/template/stat/` 不解析 aspx，但「系统参数配置」中的「导出模版路径」可被管理员修改，把它改成 `/`（Web 根）后重新上传，aspx 即被 IIS 解析，冰蝎连接执行命令（whoami 回显 `iis apppool\...`）。即：上传接口的后缀可控 + 可配置的存储路径，两者组合绕过「上传目录不解析」的防护。

## 原理

- **上传接口与参数**：`POST /controllers/Stat/ReportDefineAction.ashx?method=UploadTemplate` 为 multipart，包含 `name`（模板名/文件名）、`rdid`（模板记录 ID）、`file`（xlsx 模板文件）。服务端用 `name` 参与落盘文件名，修改为 `.aspx` 后导出模板的显示名也变成 aspx 后缀，说明扩展名取自客户端参数而未做后缀白名单。
- **默认目录不解析**：上传默认落到 `/uploadfile/template/stat/`，该目录的 IIS 配置不把 `.aspx` 交给 ASP.NET 处理器（静态文件处理），访问时不能执行代码。
- **可配置的存储路径**：后台「系统参数配置」中存在「导出模版路径」参数（代码 `stat_exp...`，默认值 `/uploadfile/template/stat/`），管理员可编辑。把它改为 `/` 后，模板上传会写到 Web 根目录，而根目录必然解析 aspx。
- **为什么能成链**：上传点只控制文件名的一部分，目录由系统参数决定；当攻击者拿到后台管理员（本例为默认口令）后，两处配置组合即可把任意后缀文件写到可解析目录，实现 WebShell 落地。
- **限制**：需要后台管理员权限；修改系统参数属于高影响操作，需在离开前复原（原文作者已复原配置）；目标 .NET/IIS 版本决定 aspx 解析行为。

## 触发条件

- 已获得后台管理员权限（弱口令/默认口令等）。
- 后台存在模板上传功能，`name`/文件名参数可控制扩展名，且上传目录来自可编辑的系统参数。
- 目标 Web 根目录允许写入，IIS 将 aspx 映射到 ASP.NET 处理器。
- 上传文件内容可以是 aspx WebShell（冰蝎/哥斯拉等）。

## 利用步骤

1. 用默认/弱口令登录后台，进入「系统设置 → 统计报表设计」，选择「国有企业资产资源排查处置汇总表」等模板，点击上传。
2. 抓包：`POST /controllers/Stat/ReportDefineAction.ashx?method=UploadTemplate`，把 `name` 参数从 `shell.xlsx` 改为 `shell.aspx`，`file` 部分上传 aspx 木马内容（或先按 xlsx 后缀重命名验证落盘）。
3. 通过下载接口（`method=DownloadTemplate&rdid=...`）或直接访问，确认落盘路径为 `/uploadfile/template/stat/国有资产汇总导出模板.aspx`，此时目录不解析。
4. 进入「系统设置 → 系统参数配置」，找到「导出模版路径」参数，将值改为 `/`，保存。
5. 重新上传 aspx 模板，访问 Web 根下的 `国有资产汇总导出模板.aspx`，IIS 解析执行；用冰蝎连接（POST 加密流量）获得命令执行（whoami 回显 `iis apppool\...`）。
6. 清理：恢复系统参数为原值、删除上传文件与模板记录。

## PoC

```http
POST /controllers/Stat/ReportDefineAction.ashx?method=UploadTemplate HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary

------WebKitFormBoundary
Content-Disposition: form-data; name="name"

shell.aspx
------WebKitFormBoundary
Content-Disposition: form-data; name="rdid"

<模板记录ID>
------WebKitFormBoundary
Content-Disposition: form-data; name="file"; filename="shell.aspx"
Content-Type: application/octet-stream

<aspx webshell 内容>
------WebKitFormBoundary--
```

```http
GET /国有资产汇总导出模板.aspx HTTP/1.1
Host: target
```

说明：原文对产品名、路径与参数值做了大量打码；aspx 是否直接解析取决于目录与系统参数，原文先验证默认目录不解析、改根目录后成功；PoC 未在本机复跑。

## 变体与关联

- 模板上传路径穿越与任意目录写入见 [[web-generic-file-upload-template-relative-path-original-filename-arbitrary-write]]；上传目录禁执行时改 web.config accessPolicy 的绕过见 [[web-dotnet-iis-upload-dir-accesspolicy-override]]。
- 后台弱口令/默认口令入口属通用问题，可作为本链前置。
- 变体：把导出路径改为其它已解析且可写目录（如 `/uploadfile/` 下别的应用目录），或把文件后缀换成 ashx/asmx 等映射到 ASP.NET 的扩展名。

## 检测与防御

- 修复：上传接口对文件名/后缀做白名单（仅允许 .xlsx 等）并重命名为随机安全名；模板存储目录固定且不可由系统参数任意修改，或对路径做规范化与根目录白名单；Web 根禁止写入。
- 检测：系统参数「导出模版路径」被修改的审计日志；上传请求中 `name`/filename 出现 .aspx/.ashx/.asmx；Web 根新增脚本文件与冰蝎特征流量。
- 响应：恢复系统参数、删除落盘文件与模板记录、排查后台账号是否被默认口令登录。
