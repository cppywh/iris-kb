---
id: web-generic-file-upload-mcms-unzip-war-zip-slip-webapps
title: MCMS 最新版 unZip 压缩包路径穿越：上传 war 后自解压到 Tomcat webapps 部署 JSP 马
type: scenario
domain: web
path: web/generic/file-upload
technique: mcms-unzip-war-zip-slip-webapps-deploy
aliases:
- MCMS unZip 路径穿越
- MCMS zip slip
- shell.war 解压到 webapps
- MCMS 5.2.8 getshell
- ZipArchiveInputStream 软链接穿越
- hutool checkSlip
tags:
- mcms
- java
- zip-slip
- file-upload
- war
- tomcat
- getshell
- checkSlip
cve: []
affected_versions: 5.2.8（原文实测；5.2.1 有 checkSlip 防护）
severity: critical
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:58:48+08:00'
  notes: 已对照原文与图01-13核对：uploadFileDenied黑名单exe/jsp/jspx/sh（图05）、unZip只检查fileUrl含../或..\（图06-09）、5.2.1 checkSlip通过getCanonicalPath拦截（图10）、5.2.8 unzip直接new File(descDir,entry.getName())写出、shell.zip含..\..\..\shell.war（图11）、webapps出现shell目录与war（图12）、/shell/shell.jsp执行whoami（图13）均吻合。核对中修正PoC解压路由为现有MCMS卡实测的/ms/template/unZip.do（staging与knowledge同步）。affected_versions按原文5.2.8实测/5.2.1有checkSlip标注；需后台template:upload权限、未实测。
---

## 一句话结论

MCMS 最新版本（原文 5.2.8）的模板解压逻辑不再调用 hutool `FileUtil.checkSlip`，`unZip` 接口虽然检查了 `fileUrl` 参数中的 `../`，却没有校验 zip 内每个 entry 的名称；攻击者上传一个含 `..\..\..\shell.war` entry 的 zip（`.war` 不在上传黑名单），再触发解压，即可把恶意 war 写到 Tomcat webapps 目录，由 Tomcat 自动部署后访问其中的 JSP 马 getshell。

## 原理

- **上传黑名单不含 war**：后台模板上传 `uploadTemplate` 用 `uploadFileDenied` 黑名单拒绝 `.exe/.jsp/.jspx/.sh`，但 `.war` 未列入，因此含 JSP 的 war 可以作为普通 zip/模板包上传。
- **unZip 只检查参数**：`TemplateAction#unZip` 对 `fileUrl` 参数检查是否包含 `../` 或 `..\`，但没有检查 zip 内部 entry 名。攻击者上传的 zip 文件名正常，恶意路径藏在压缩包条目里，绕过参数检查。
- **解压实现缺 checkSlip**：5.2.1 的 `unzip` 在写文件前调用 `cn.hutool.core.io.FileUtil#checkSlip`，用 `getCanonicalPath` 判断目标是否逃出父目录，`../` 会报错；最新版本（5.2.8）的 `unzip` 直接 `new File(descDir, entry.getName())` 并 `FileOutputStream` 写出，没有 canonical 校验。
- **Windows 路径分隔符**：entry 名使用 `..\..\..\shell.war`（反斜杠），Java `File` 在 Windows 上把反斜杠当分隔符，逐级跳出模板目录到达 webapps；代码虽按 `/` 拆目录，但最终 `new File(descDir, entry.getName())` 仍按平台分隔符解析，从而穿越。
- **WAR 自动部署**：Tomcat 监控 webapps 目录，发现 `shell.war` 后自动解压部署为 `/shell`，访问 `/shell/shell.jsp` 即可执行命令（原文用 Godzilla/命令马验证 whoami）。
- **前置条件**：需要后台模板管理权限（`template:upload`）；目标以 war 形式部署在 Tomcat，且模板目录相对 webapps 的层级允许用若干 `..\` 到达 webapps。

## 触发条件

- MCMS 使用存在缺陷的版本（原文实测 5.2.8；5.2.1 有 checkSlip 防护），后台模板上传/解压功能可用。
- 攻击者拥有后台账号且有 `template:upload` 权限。
- 目标以 WAR 部署在 Tomcat（或其他会解析并部署 war/解压目录的容器），webapps 目录可写且自动部署。
- 上传接口黑名单未拦截 war/zip，且解压路径未做 canonical 校验。
- 操作系统路径分隔符与 entry 构造匹配（原文 Windows 环境用 `..\`；Linux 环境需用 `../` 并确认实现行为）。

## 利用步骤

1. 登录 MCMS 后台，确认模板管理/上传接口（`uploadTemplate`）与解压接口（`unZip`）可用，记录路由前缀与参数。
2. 制作恶意 war：包含 `shell.jsp`（命令马/哥斯拉马），打包为 `shell.war`。
3. 把 `shell.war` 以 entry 名 `..\..\..\shell.war` 打入 `shell.zip`（保留正确压缩结构，注意 Windows 分隔符）。
4. 通过 `uploadTemplate` 上传 `shell.zip`（zip 不在黑名单），得到其在模板目录下的路径/文件名。
5. 调用 `unZip?fileUrl=<上一步路径>` 触发解压；由于 `fileUrl` 不含 `../`，参数检查通过，zip entry 的穿越路径把 `shell.war` 写到 webapps。
6. 等待 Tomcat 自动部署，访问 `http://target/shell/shell.jsp`（或对应上下文）执行命令；如未自动部署，可触发容器 reload 或等待扫描周期。
7. 清理上传的 zip 与 war/部署目录，避免留下痕迹。

## PoC

```text
shell.zip
└── ..\..\..\shell.war   （war 内包含 shell.jsp）

# 上传 zip
POST /ms-mcms/ms/file/uploadTemplate.do  （后台会话，multipart，filename=shell.zip）

# 触发解压（fileUrl 参数不含 ../，通过检查；路由以现有 MCMS 卡实测的 /ms/template/unZip.do 为准）
GET /ms-mcms/ms/template/unZip.do?fileUrl=<上传后的 zip 路径>

# Tomcat 自动部署后访问
http://target/shell/shell.jsp?pwd=xxx&i=whoami
```

原文实测：解压后 webapps 下出现 `shell` 目录与 `shell.war`，访问 `/shell/shell.jsp` 返回命令执行结果。

## 变体与关联

- 同系统同类原语：MCMS 5.2.4 模板 unZip 的 `../../test.html` 路径穿越写入与 XSS 演示见 [[web-java-component-mcms-template-unzip-zipslip]]；本卡在 5.2.8 用 `..\..\..\shell.war` 穿越到 Tomcat webapps 并自动部署 JSP 马，完成了从任意写入到 RCE 的实测链，版本、payload 与最终危害不同。
- 同系统另一条上传链：MCMS 5.4.1 `uploadTemplate` 用图片魔数绕过 MIME/后缀双检查，见 [[web-generic-file-upload-mcms-uploadtemplate-zip-magic-header-jsp]]；本卡是 unZip entry 路径穿越，机制不同。
- MCMS 模板删除路径穿越见 [[web-generic-file-inclusion-mcms-template-delete-traversal]]、[[web-generic-file-inclusion-mcms-5-3-1-template-delete-slash-dotdot-bypass]]。
- 通用 zip slip：entry 名含 `../`/`..\`、绝对路径、符号链接；不同语言/库的 canonical 校验差异（hutool checkSlip、Java ZipFile、Python zipfile）可参考 web/generic/file-upload 其他解压卡。
- Linux 部署时注意分隔符与 Tomcat 目录结构；war 也可换成 jspx、jar 内嵌等其它可部署格式。

## 检测与防御

- 升级到修复版本；解压前对每个 entry 做 canonical 校验（`getCanonicalPath().startsWith(parent)`）、拒绝绝对路径与 `..`，并禁止解压到 Web 可执行目录。
- 上传黑名单补充 war/jar 等可部署格式；模板上传与解压目录分离，解压目录不可被容器解析。
- 限制后台模板管理权限，最小化可上传用户；对解压产物做文件类型白名单。
- 检测：zip entry 中出现 `../`/`..\`、上传后紧跟 unZip、webapps 目录新增 war/目录、访问新部署路径的 JSP 请求。
