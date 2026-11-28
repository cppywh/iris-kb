---
id: web-java-rce-windows-command-exec-certutil-base64-jsp-write-cmdline-truncation
title: Windows 命令执行写 JSP 受特殊字符限制：本地 certutil 编码 Base64、目标 certutil -decode 落地，并处理 cmd 行长截断缺尾
type: scenario
domain: web
path: web/java/rce
technique: windows-command-exec-certutil-base64-file-drop
aliases:
- certutil -decode 写马
- echo 特殊字符写不进 JSP
- Base64 落地 webshell
- cmd 行长截断补全
- 百分号无法写入
tags:
- windows
- certutil
- base64
- command-execution
- webshell
- jsp
- file-write
- post-exploitation
- echo
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V815
  verified_at: '2026-11-15T12:19:53+08:00'
  notes: 已对照原文与21张图核对：图10 echo 写文件报系统找不到指定的路径、11 本地 certutil -encode 855->1232 与 -decode 1232->855、12 分段追加产生重复行、13 工具以 cmd /c echo 写入 Base64（%20/%3E 编码）、14/15 目标 certutil -decode 成功（1142->854）、16 访问 JSP 报 500 Unterminated [<%%] tag、17/18 type 回读确认尾部缺 >、19-21 连马与命令执行均与正文一致。dedup 最高候选 pentest-c2-os-shell-echo-chunked-certutil-decode-payload-drop（cosine 0.8487）为 SQL os-shell 投递 C2 EXE，场景与目标文件类型不同，非同一条链，保留。cve 为空正确；原文未给版本。未验证点：未在真实 Windows 复测 8191 行长截断与 certutil 裸 Base64 解码行为。
---

## 一句话结论

只有命令执行、没有文件上传且目标不出网时，若直接 echo 写 JSP 因 `%` 等特殊字符或路径失败，可先在本地用 certutil 把 JSP 编码成 Base64 文本，把只含字母数字和 `+ / =` 的文本 echo 到目标 `.txt`，再用系统自带的 `certutil -decode` 还原成 JSP；注意 cmd 命令行长度限制会截断内容，导致 JSP 缺尾部 `>` 而报 500，需要补写。

## 原理

- **echo 写 JSP 的失败点**：cmd 中 `%` 触发变量展开（`%VAR%`），`<` `>` `&` `|` `^` 是重定向/管道/转义元字符；而 JSP 必然包含 `<%` 与 `%>`，直接 echo 会被 cmd 改写或直接报错（文章里 echo 写文件报「系统找不到指定的路径」，加单双引号也无法解决）。即使使用 `cmd /c echo ... > file`，内容里的这些元字符仍然生效。
- **为什么 Base64 可行**：Base64 字母表只有 `A-Z a-z 0-9 + / =`，不含 cmd 的特殊元字符，整段内容可以安全地作为 echo 参数写入文本文件；`+ / =` 在 cmd 中无需转义（走 URL 传参时仍要做 URL 编码，文章工具把空格等编码为 `%20`）。
- **certutil 编解码**：certutil 是 Windows 自带的证书工具，`certutil -encode in out` 输出 Base64 文本（可带 BEGIN/END CERTIFICATE 头，`-decode` 也能接受裸 Base64），`certutil -decode in out` 把 Base64 还原为任意字节文件。它位于 System32 且在 PATH 中，命令执行可直接 `cmd /c certutil.exe -decode ...` 调用，因此把「受限字符集的文本写入」转换成了「任意内容文件落地」。
- **行长截断**：cmd.exe 单条命令行有约 8191 字符上限，超长 Base64 一次 echo 会被截断；表现是本地测试正常、目标 decode 出来的 JSP 缺最后几个字符（文章缺了结尾 `>`，访问报 HTTP 500 `Unterminated [&lt;%] tag`）。分段追加时 `>` 与 `>>` 混用还会把同一段重复写入，需要单独核对。
- **为什么成立**：命令执行进程与 Web 容器同机同权限，certutil 编解码不依赖网络和额外工具；只要目标目录可写且 Web 可访问，就能落地任意脚本文件。

## 触发条件

- Windows 目标存在命令执行（Java `Runtime.exec`、数据库命令执行、CI 任务等），能执行 `cmd /c`。
- 无法上传文件、无法出网下载（否则可直接 `certutil -urlcache -split -f` 下载整马）。
- 目标目录可写且 Web 可访问；目标为 JSP/Tomcat 这类需要 `%` 等特殊字符的脚本文件。
- 目标存在 certutil（Windows 默认自带）。

## 利用步骤

1. 本地准备最小 JSP webshell，执行 `certutil -encode shell.jsp shell.txt` 得到 Base64 文本（也可用 `base64 -w0`）。
2. 估算长度：单条命令可容纳时一次写入 `cmd /c echo <base64> > C:\path\shell.txt`；超过约 8000 字符时按段用 `>>` 追加，避免 `>`/`>>` 混用产生重复行。
3. 目标执行 `cmd /c certutil.exe -decode C:\path\shell.txt C:\path\shell.jsp`。
4. 回读校验文件尾部（`cmd /c type` 或再次 `certutil -encode`）；若因截断缺 `>`，用 cmd 的 `^` 转义单独追加缺失字符（或用 PowerShell `Add-Content`），再次访问确认不再 500。
5. 访问 `http://target/path/shell.jsp`，连接 webshell。

## PoC

```bat
:: 本地：JSP 编码为 Base64 文本
certutil -encode shell.jsp shell.txt

:: 目标（经命令执行，注意以 cmd /c 方式执行）
cmd /c echo <Base64 文本> > C:\path\shell.txt
cmd /c certutil.exe -decode C:\path\shell.txt C:\path\shell.jsp
```

文章实际把文件写进 Solr 部署目录再用 `/solr/...jsp` 访问；Base64 内容较长时分段追加，最后 decode 并补上被截断的 `>`。

## 变体与关联

- [[web-java-component-tomcat-nooutbound-echo-jsp-webshell-memshell-fallback-suo5]]：内容简单、无特殊字符时直接 echo 逐行写 JSP 即可；本卡解决 `%` 等无法直接 echo 的情况。
- Linux 对偶：`echo <base64> | base64 -d > shell.jsp`。
- PowerShell 替代：`[IO.File]::WriteAllBytes(path,[Convert]::FromBase64String(b64))` 可一次写入并规避 cmd 命令行长度限制。
- 关联 [[web-java-component-solr-velocity-rce-windows-cmd-c-jsp-webshell-auth-filter-gap]]：Solr 场景下的完整落地链。

## 检测与防御

- 检测：Sysmon/EDR 记录 `certutil.exe -decode` 以及 `cmd /c echo` 向 Web 目录写 `.txt`/`.jsp`；Web 目录新增 JSP；包含大段 Base64 的超长命令行；Web 访问日志出现新 JSP 的请求。
- 防御：最小权限运行 Web/Solr 服务账户，撤销对部署目录的写权限；监控 certutil 解码等 LOLBin 行为；对 Web 目录做文件完整性监控；WAF/网关限制异常命令执行入口。
