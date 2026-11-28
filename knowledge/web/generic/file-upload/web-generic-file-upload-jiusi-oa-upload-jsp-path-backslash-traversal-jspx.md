---
id: web-generic-file-upload-jiusi-oa-upload-jsp-path-backslash-traversal-jspx
title: 九思OA（jsoa）upload.jsp 的 path 参数用 Windows ..\ 反斜杠穿越绕过目录限制 + jspx 黑名单绕过 getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: jiusi-oa-upload-path-backslash-traversal-jspx
aliases:
- 九思OA getshell
- jsoa upload.jsp
- path 参数上传目录
- 反斜杠 ..\ 目录穿越
- jspx 黑名单绕过
- cooperate peopleinfo 上传目录
tags:
- web
- file-upload
- jsp
- jspx
- webshell
- path-traversal
- backslash
- blacklist-bypass
- oa
severity: critical
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V749
  verified_at: '2026-11-14T12:05:19+08:00'
  notes: 已对照原文与33张截图核对：九思OA 登录页（admin1/技术支持九思软件）、/jsoa/ 资源、upload.jsp path=cooperate/peopleinfo 与 mode=add 参数、shell.jsp 被黑名单拒绝、shell.jspx 上传成功（612 字节）、/upload/<年>/<path>/<年>_<时间戳>.<后缀> 目录结构、cooperate 下 jspx 400 Invalid path 而同目录 txt 可访问、path=../ 返回 500、path=/ 落盘 /upload/2023/ 仍 400、path=..\ 上传成功（响应 var path="../"）并以 ?cmd=dir 回显 application.properties/logs/start.bat 等命令执行均与原文一致。修正：400 Invalid path 的成因原文未深究，已把“该目录不按 JSP 解析”改为现象描述+Tomcat 拒绝，避免把推测写成结论。未验证点：最终穿越目标目录层级被原文打码；400 的具体成因需复验。dedup：候选均为其它产品/通用上传卡，非同一链；dup-scan.json 无涉及本篇 pair。原文未标注受影响版本（Tomcat 6.0.41 为观测环境），affected_versions 不设。
---

## 一句话结论

九思OA（前端资源路径为 `/jsoa/`）登录后的附件上传接口 `upload.jsp` 用请求参数 `path` 决定保存子目录，文件落到 `/upload/<年>/<path>/<年>_<时间戳>.<后缀>`；其扩展名黑名单只拦 `jsp` 不拦 `jspx`，而 `path=../` 被拒（HTTP 500）时改用 Windows 反斜杠 `path=..\` 即可完成目录穿越，把 jspx 写入可解析目录并执行，最终命令执行 getshell；原文以弱口令登录进入后台后完成整条链。

## 原理

- **path 参数决定落盘子目录**：抓包可见上传请求形如 `POST /.../upload.jsp?path=cooperate&mode=add&fileName=attachName&saveName=attachSaveName...`，`path` 即保存目录名；不同上传点对应不同值（协同附件为 `cooperate`，个人头像为 `peopleinfo`），生成的文件名由服务端拼成 `<年>_<时间戳>.<原后缀>`，页面 JS 把该文件名回显到隐藏域，便于攻击者拼出访问 URL：`/upload/<年>/<path>/<年>_<时间戳>.<后缀>`。
- **黑名单漏掉 jspx**：上传 `shell.jsp`（JSP shell 内容）时页面弹窗拒绝，改传 `shell.jspx` 即上传成功（响应里回显 612 字节的 jspx 文件名），说明扩展名校验是黑名单且未覆盖 jspx——JSPX 是 JSP 的 XML 语法形式，Tomcat 同样会编译执行。
- **目录与解析差异**：把 jspx 放在 `/upload/<年>/cooperate/` 下访问返回 `400 Invalid path`（Tomcat 拒绝该请求；原文未深究 400 的具体成因，现象上是该目录的 jspx 未被执行），同目录的 `.txt` 却可正常访问，说明目录本身 Web 可达；作者据此判断需要把 jspx 移到会解析 JSP 的目录（根目录方向）。
- **穿越过滤与反斜杠绕过**：`path=../` 直接 500（存在跨目录检测）；`path=/` 只让文件上浮一层（`/upload/<年>/`），jspx 仍不解析；改用 `path=..\` 时上传成功，jspx 落到会被解析的目录并可通过 `?cmd=dir` 执行命令。成立原因是 Windows 同时把 `\` 当路径分隔符，而过滤逻辑只处理了 `/` 形式的 `../`，反斜杠序列未被识别/拦截，Java 侧 `new File(...)` 拼接时仍按 Windows 语义向上穿越。
- **完整链**：弱口令进入 OA → 找到附件上传 → path 参数探测上传目录结构 → jspx 黑名单绕过 → `..\` 穿越把 jspx 投递到可解析目录 → 访问带命令参数的 jspx 执行任意命令（原文使用带 AES 密钥校验的 Behinder JSPX 马，误删页面后重传命令马）。

## 触发条件

- 目标为使用该上传组件的九思OA（jsoa）且附件上传接口可由登录用户访问（原文经弱口令 admin1 进入后台，属登录后利用）。
- 服务端为 Windows（反斜杠 `..\` 穿越成立的前提）。
- 扩展名黑名单未覆盖 `jspx`（或存在其它可执行后缀）；上传目录可写，且存在能够解析 JSP/JSPX 的可达目录。
- 上传接口把 `path` 参数直接拼进保存路径，且对 `../` 有检测但未处理 `..\`。

## 利用步骤

1. 弱口令/已有账号登录 OA，进入协同工作等带附件上传的页面，抓上传请求，记录 `upload.jsp?path=<目录>&mode=add...` 与回显的 `<年>_<时间戳>.<后缀>` 文件名。
2. 先传 `shell.jsp` 确认被黑名单拦截，再传 `shell.jspx`（Behinder JSPX 或最小 JSPX 命令马）确认上传成功。
3. 按 `/upload/<年>/<path>/<年>_<时间戳>.jspx` 拼接访问；若返回 400/不解析，说明该目录不执行脚本。
4. 尝试 `path=../`（观察是否 500）、`path=/`（观察落点变化）等；若 `../` 被拦，改用 `path=..\` 再上传 jspx。
5. 访问新路径下的 jspx（如追加 `?cmd=dir`）确认命令执行；随后上传正式 webshell/内存马并取证（原文 `dir` 回显 application.properties、logs、start.bat 等 OA 安装目录文件）。

## PoC

```http
POST /<jsoa路径>/upload.jsp?path=..\&mode=add&fileName=attachName&saveName=attachSaveName HTTP/1.1
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="file"; filename="shell.jspx"
Content-Type: application/octet-stream

<JSPX/Behinder 马内容>
------x--
```

响应回显生成的 `<年>_<时间戳>.jspx` 文件名后，访问穿越后的目录（原文最终以 `?cmd=dir` 成功执行，列出 OA 目录）：

```text
GET /upload/.../<年>_<时间戳>.jspx?cmd=dir
```

说明：原文为黑盒实战记录，页面与 URL 部分打码；`path=../` 返回 500、`path=..\` 上传成功并执行是关键差异点，具体目录层级需按目标实际结构验证。

## 变体与关联

- 参数变体：同一上传组件可能还有其它 `path` 取值（原文确认 `cooperate`、`peopleinfo`），可枚举出更多可写目录；也可尝试 `path=..\..\`、多个反斜杠组合。
- 绕过变体：黑名单场景可继续尝试 `jspx`、`jspf`、大小写、`;` 截断等；穿越过滤可尝试反斜杠、双写、URL 编码 `%5c`。
- 关联：`[[web-generic-file-upload-jsp-uploadpath-param-any-extension-timestamp-rename]]`（保存目录由参数决定、后缀不校验的通用形态，本卡是其反斜杠穿越 + 黑名单漏 jspx 的产品实例）；`[[web-generic-file-upload-cdg-uploadsoftware-patch-traversal-webshell]]`、`[[web-generic-file-upload-ccflow-iis-webconfig-aspx]]`（均为 Windows 反斜杠/路径拼接穿越的不同产品路线）。
- 入口关联：弱口令进入后台是原文的实际入口；若上传接口无需登录，则可去掉该前提。

## 检测与防御

- 上传保存目录服务端固定或用 ID 映射，禁止客户端传 `path` 目录名；对最终路径做 `getCanonicalPath` 校验并确认位于允许根目录内（同时覆盖 `/` 与 `\`）。
- 扩展名白名单 + 内容魔数校验 + 重命名为无脚本后缀；上传目录与 Web 根分离并禁止脚本解析（Tomcat 侧用独立虚拟目录/静态服务）。
- 目录级防护：禁止 `/upload/` 目录解析 JSP/JSPX；对 `*.jspx` 请求统一 403。
- 检测：上传请求的 `path`/文件名含 `..`、`..\`、`%5c`、`jspx` 等高危特征；响应中出现新生成的脚本文件名；Web 日志出现对 `/upload/**` 下 `*.jsp(x)` 的访问或带 `cmd=` 参数的请求；OA 账号异常登录（弱口令）与上传后立即访问的组合告警。
- 账户侧：修改默认/弱口令，限制上传点仅授权角色可用。
