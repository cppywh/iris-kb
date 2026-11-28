---
id: web-generic-ssrf-taocms-spider-front-url-regex-output-file-read
title: TaoCMS 3.0.2 后台采集 SSRF：front 参数任意 URL，titlepreg 传 (.*) 强制回显抓取内容，file:// 末尾 ?/# 截断拼接页码
type: scenario
domain: web
path: web/generic/ssrf
technique: taocms-spider-front-ssrf-regex-output-file-read
aliases:
- TaoCMS 采集 SSRF
- 后台采集功能 SSRF
- titlepreg (.*) 回显
- 可控正则 SSRF 回显
- file:// 末尾问号截断页码
- 爬虫 SSRF 端口探测
tags:
- web
- ssrf
- php
- taocms
- crawler
- file-read
- preg-match
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: TaoCMS 3.0.2
verification:
  verified_by: verifier-V729
  verified_at: '2026-11-14T05:10:24+08:00'
  notes: 已对照原文与 28 张截图核对：fetchurl 优先 curl、回退 file_get_contents，front/back/titlepreg 均未过滤；titlepreg (.*) 经 createpreg 拼成正则后 preg_match 捕获回显；file:// 末尾 ?/# 截断拼接的页码已按截图修正为 start/each 循环；PoC 与截图一致。未实际复现。
---

## 一句话结论

TaoCMS 3.0.2 后台「采集」功能的 `front` 参数被直接交给 `fetchurl()` 抓取、没有协议/内网校验，形成 SSRF；抓取结果默认按 `titlepreg` 做 `preg_match` 后只回显捕获内容，攻击者把 `titlepreg` 设为 `(.*)` 即可让响应完整回显，再用 `file:///...?` 或 `file:///...#` 让追加在 URL 后的采集页码变成 query/fragment，从而任意文件读取与内网端口探测。

## 原理

- **入口与数据流**：后台 `admin.php?action=spider&ctrl=execute` 的采集表单接收 `front`（目标 URL）、`start`/`each`（起始页码与采集页数）、`back`（URL 后缀）、`titlepreg`/`contentpreg`（标题/正文正则）、`basecode` 等参数。`Module/Spider.php` 的 `execute()` 为页码范围循环调用 `fetchurl($front…)`，而 `fetchurl()` 只是把传入链接交给 HTTP 抓取逻辑并返回内容，对 URL 的 scheme、主机、端口没有任何白名单或私网过滤。
- **为什么能回显**：抓取后代码先按 `basecode` 转码，随后用 `preg_match($titlepreg, $article, $titlearray)` 取标题并赋给 `data['name']` 打印。`titlepreg` 来自请求，`createpreg()` 只是对传入字符串做替换后拼成正则。传 `(.*)` 时正则带捕获组、匹配整段内容，`preg_match` 的第三个参数被填充，页面就会把抓取到的完整响应作为“标题”输出——把盲 SSRF 变成可回显 SSRF。
- **为什么要带 `?`/`#`**：采集会从 `start` 起始、按 `each` 页数循环，把页码 `$i` 与 `back` 后缀拼到 URL 末尾（如 `file:///D:/1.txt` 变成 `file:///D:/1.txt1.htm`），直接读文件会因多余数字失败。`file://` 的 query/fragment 不属于本地路径，所以在末尾加 `?` 或 `#` 即可把后拼的数字“注释”掉：`file:///D:/1.txt?` 或 `file:///D:/1.txt%23`。
- **可扩展面**：把 `front` 指向 `http://127.0.0.1:<port>/?` 可探测内网端口/服务（响应或错误信息回显）；指向云元数据、内网管理接口等同理。scheme 取决于后端抓取实现是否允许 `file://` 等包装器。
- **成立前提**：攻击者已登录后台（采集功能通常在后台），或存在后台认证绕过；服务端抓取实现未收窄协议（`fetchurl` 优先走 curl，curl 默认支持 `file://`；无 curl 时回退 `file_get_contents`，需 `allow_url_fopen` 开启）；`titlepreg` 等参数未被服务端强制覆盖。

## 触发条件

- 目标为 TaoCMS 3.0.2（或相同采集模块实现），攻击者能进入后台采集功能。
- `front` 参数用户可控且后端抓取前不做 scheme/主机/端口校验。
- `titlepreg`（或同类正则参数）用户可控，且结果被 `preg_match` 捕获后回显。
- 采集逻辑会在 URL 末尾拼接页码，需要通过 `?`/`#` 截断。
- 服务端抓取实现允许目标协议（curl 分支默认支持 `file://`；回退 `file_get_contents` 时依赖 `allow_url_fopen`；HTTP 内网探测另需网络可达）。

## 利用步骤

1. 登录后台，进入采集页面，提交一次正常采集（目标填公网页面），确认响应中出现服务端抓取的标题/内容——说明回显链路可用。
2. 把 `titlepreg` 改为 `(.*)`（带捕获组），`contentpreg` 可同样改为 `(.*)`，再次采集，确认响应回显完整抓取内容。
3. 读取本地文件：`front=file:///D:/1.txt#`（Windows）或 `file:///etc/passwd#`（Linux），`?`/`#` 必须带；若 `#` 被过滤可用 URL 编码 `%23`，`?` 用 `%3f`。
4. 探测内网端口：`front=http://127.0.0.1:3306/?`、`http://10.0.0.1:6379/?` 等，按响应/报错差异判断端口开放与服务类型。
5. 对可访问的云元数据/内网管理接口继续读取敏感信息；必要时串联内网其他漏洞。
6. 清理采集任务与产生的临时文件，避免留下明显日志。

## PoC

```http
GET /admin/admin.php?front=file%3A%2F%2F%2FD%3A%2F1.txt%23&start=1&rend=2&back=.htm&each=2&basecode=utf-8&titlepreg=%28.*%29&contentpreg=%28.*%29&cat=0&llink=1&action=spider&ctrl=execute&Submit=%E5%BC%80%E5%A7%8B%E9%87%87%E9%9B%86&test=1 HTTP/1.1
Host: target
Cookie: <管理员会话>
Referer: http://target/admin/admin.php?action=spider&ctrl=display
```

```text
# 端口探测
front=http://127.0.0.1:3306/?
# Linux 本地文件
front=file:///etc/passwd%23
```

说明：结构复现的通用 payload，版本、参数名与路径按目标源码调整；不访问、不执行。

## 变体与关联

- 变体：回显正则换成 `contentpreg` 或其它把抓取结果写库/写文件的字段；若只回显标题，用 `(.*)` 捕获全文即可。
- 变体：页码拼接后缀不是数字时可改用 `?`/`#` 之外的分隔（如 `&`）；URL 编码 `%3f`/`%23` 可绕过对 `?`/`#` 的简单过滤。
- 变体：抓取实现若支持 `gopher://`/`dict://` 可进一步打内网服务；仅 HTTP 时做端口探测与内网 Web 访问。
- 关联：[[web-generic-ssrf-curl-pathinfo-extension-windows-fragment-query-bypass]]（同样利用 `file://` 的 `?`/`#` 语义，但该卡是绕过扩展名白名单，本卡是截断采集拼接的页码）；[[web-generic-ssrf-langflow-api-request-url-component-ssrf]]（组件抓取 URL 无校验的同类 SSRF）。
- 边界：后台不可达、`front` 被强制白名单、`titlepreg` 被固定、`file://` 被抓取实现禁用（curl 收窄协议，或 `allow_url_fopen=Off` 且无 curl）时，文件读取失效（HTTP 内网探测仍可能可用）。

## 检测与防御

- **SSRF 面**：采集/回调类功能对 URL 做 scheme 白名单（只允许 http/https）、解析后校验 IP 不属于私网/环回/链路本地/云元数据网段，禁用重定向或对每跳重校验；禁止 `file://`、`gopher://` 等包装器。
- **参数加固**：正则参数由服务端固定或从枚举中选择，禁止用户传入任意正则；对抓取结果统一做长度限制与安全渲染。
- **权限与审计**：采集等高风险后台功能最小权限化、加二次认证；记录采集目标 URL、操作者与响应摘要，对访问 127.0.0.1/内网段/元数据地址的采集请求告警。
- **网络层**：Web 服务器出站限制到必要目标，元数据服务启用 IMDSv2/访问控制，内网端口不对 Web 主机开放。
