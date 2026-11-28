---
id: web-java-component-weblogic-consoleapp-webapp-images-jsp-webshell
title: WebLogic RCE 后写 JSP WebShell：用 login_WebLogic_branding.png 反查 consoleapp webapp 根目录，落 images 目录被 console 静态服务解析
type: scenario
domain: web
path: web/java/component/weblogic
technique: weblogic-consoleapp-webapp-image-path-jsp-webshell
aliases:
- WebLogic 找 webroot
- login_WebLogic_branding.png 定位
- consoleapp webapp 上传 jsp
- WebLogic 图片路径反查根目录
- WebLogic 冰蝎马
- WebLogic webshell 落盘位置
tags:
- weblogic
- java
- jsp
- webshell
- consoleapp
- webapp
- rce
- post-exploitation
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V775
  verified_at: '2026-11-14T17:57:17+08:00'
  notes: 已对照原文及全部60图核对：图04 工具 ECHO_ALL 命令执行 whoami=weblogicadministrator；图06 F12 取得 /console/framework/skins/wlsconsole/images/login_WebLogic_branding.png；图07 dir C:/s/b|find 反查出 C:\Oracle\Middleware\Oracle_Home\wlserver\server\lib\consoleapp\webapp\framework\skins\wlsconsole\images；图08 Shell上传 PATH 即该 images 目录写 JSP；图09 冰蝎连接 http://192.168.2.11:7001/console/framework/skins/wlsconsole/images/shell.jsp 成功，全链与卡一致。查重：与 pentest-persistence-java-webroot-discovery-jsp-drop 等仅 related（通用 java/ERP webroot 枚举 vs WebLogic 默认登录页静态资源相对路径反查 consoleapp），非同链，保留。未验证点：原文未给具体反序列化 payload/漏洞编号；consoleapp 目录写权限依赖运行账户（原文以 weblogicadministrator 成功）。
---

## 一句话结论

拿到 WebLogic 的命令执行（反序列化/T3/工具 ECHO 回显）但还没有稳定 WebShell 时，可以先访问默认登录页 `/console/login/LoginForm.jsp`，用浏览器 F12 取得 `login_WebLogic_branding.png` 的 URL 路径 `/console/framework/skins/wlsconsole/images/login_WebLogic_branding.png`，再在目标上执行 `dir C:\ /s /b | find "login_WebLogic_branding.png"` 反查出 consoleapp webapp 的绝对目录（如 `C:\Oracle\Middleware\Oracle_Home\wlserver\server\lib\consoleapp\webapp\framework\skins\wlsconsole\images\`），把 JSP WebShell 写到该 images 目录，即可通过 `/console/framework/skins/wlsconsole/images/shell.jsp` 由 WebLogic console 应用解析执行，用冰蝎等管理端连接。

## 原理

- **consoleapp 是 WebLogic 自带的 Web 应用**：管理控制台部署在 `<Oracle_Home>/wlserver/server/lib/consoleapp/webapp`，其静态资源（skins/wlsconsole/images 下的 png、css 等）由容器直接从磁盘按 URL 路径提供；console 应用的 JSP servlet 映射会把该应用目录下的 `.jsp` 交给 JSP 编译器处理，因此只要文件写进这个 webapp 目录，就以 WebLogic 进程权限执行。
- **用默认页面反查 webroot**：登录页 `LoginForm.jsp` 引用 `login_WebLogic_branding.png` 等图片，F12/网络面板能看到 `/console/framework/skins/wlsconsole/images/...` 这个相对路径；在目标文件系统上 `dir <盘> /s /b | find "<文件名>"` 即可把相对路径映射到绝对目录。这比盲猜安装路径可靠，且不依赖具体版本目录结构。
- **为什么选 images 目录**：consoleapp webapp 下 `framework/skins/wlsconsole/images` 是静态资源目录，通常随安装存在、Web 进程可写（若 RCE 获得的正是 weblogic 进程用户），且 URL 前缀 `/console/...` 默认对网络开放；JSP 文件放进去后仍会被 console 的 JSP 引擎解析，从而得到可交互 WebShell（冰蝎/蚁剑）。
- **与 bea_wls_internal 的差异**：`bea_wls_internal` 是另一个默认内部应用（wls-wsat 类漏洞常把文件写到那里）；consoleapp 的优势是大多数 WebLogic 安装都带 console，且 `/console` 路径通常已对外暴露。两条落盘路线可互为备用。
- **前提**：命令执行/任意文件写能写到该目录（进程用户对目录有写权限），且知道文件对应 URL——路径映射由 console 应用固定，无需修改配置。

## 触发条件

- 已获得 WebLogic 的命令执行或任意文件写入能力（T3/IIOP 反序列化、CVE-2017-10271、wls-wsat、CVE-2020-14882 等任一路径，或工具回显可执行系统命令）。
- 目标为 WebLogic（console 应用存在），`/console/login/LoginForm.jsp` 可访问。
- WebLogic 进程账户对 consoleapp webapp 目录可写。
- 无 WAF/文件防护拦截 jsp 写入与访问（或可变形绕过）。

## 利用步骤

1. 访问 `http://target:7001/console/login/LoginForm.jsp`，F12 或直接请求 `/console/framework/skins/wlsconsole/images/login_WebLogic_branding.png` 确认 console 静态资源存在。
2. 在目标上执行 `dir C:\ /s /b | find "login_WebLogic_branding.png"`（Linux 用 `find / -name login_WebLogic_branding.png`），得到 consoleapp webapp 的绝对路径。
3. 通过已有 RCE/文件管理把 `shell.jsp`（冰蝎/哥斯拉/蚁剑马）写到该 `...\wlsconsole\images\` 目录。
4. 访问 `http://target:7001/console/framework/skins/wlsconsole/images/shell.jsp` 验证解析（返回马页面或冰蝎握手），用管理端连接。
5. 用 WebShell 做后续内网侦察/横向；按需清理上传文件。

## PoC

```text
# 1. 确认默认登录页与图片路径
GET http://target:7001/console/login/LoginForm.jsp
GET http://target:7001/console/framework/skins/wlsconsole/images/login_WebLogic_branding.png

# 2. 目标上反查 webroot（Windows）
cmd> dir C:\ /s /b | find "login_WebLogic_branding.png"
C:\Oracle\Middleware\Oracle_Home\wlserver\server\lib\consoleapp\webapp\framework\skins\wlsconsole\images\login_WebLogic_branding.png

# 3. 把 shell.jsp 写入同目录后访问
GET http://target:7001/console/framework/skins/wlsconsole/images/shell.jsp
# 冰蝎/蚁剑连接该 URL，密码按马配置
```

（原文使用 GUI 漏洞利用工具的"文件上传/命令执行"功能完成落盘，未给出具体的反序列化 payload；本卡按实际文件路径与 URL 还原流程。）

## 变体与关联

- 备选落点：`bea_wls_internal` 目录（wls-wsat/CVE-2019-2725 常写到 `bea_wls_internal` 下，见 [[web-java-component-weblogic-wls-wsat-jsp-upload-indirect-fetch]]）。
- 部署型落盘：console 弱口令登录后部署 war 包，见 [[web-java-component-weblogic-console-weak-password-war-deploy-shell]]。
- 未授权入口：CVE-2020-14882 路径穿越进 console 并执行 MVEL，见 [[web-java-component-weblogic-cve-2020-14882-wls-console-path-traversal-mvel]]。
- 通用思路：任何 Web 服务器 RCE 后都可用「默认页面静态资源相对路径 + find 反查」定位 webroot（Nginx/Apache/Tomcat 同理）。
- 边界：consoleapp 目录只读或进程账户无写权限时失败；目标删除 console 应用或自定义部署时路径不存在；部分版本 console 静态资源对 jsp 的解析受配置影响需实测。

## 检测与防御

- 检测：consoleapp webapp 目录（framework/skins/wlsconsole/images 等）出现未知 .jsp 文件；访问 `/console/.../*.jsp` 的非管理端请求；WebLogic 进程创建 shell/网络连接。
- 修复：升级 WebLogic 并打反序列化补丁；收敛 `/console` 访问（仅管理网段）；Web 目录只读（WebLogic 进程账户对 consoleapp 目录无写权限）。
- 加固：WAF 拦截 Web 目录写 jsp 与异常 URL；文件完整性监控 console/webapp 目录；最小权限运行 WebLogic（避免以可写系统目录的账户运行）。
