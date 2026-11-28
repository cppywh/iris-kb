---
id: web-java-component-oasys-userpanel-image-requesturi-replace-traversal-read
title: oasys OA image/** 接口把 requestURI 去掉 /image 后直接拼 rootpath 读文件：删除 /image 后残留的 .. 与斜杠重组出 ../ 穿越任意文件读取
type: scenario
domain: web
path: web/java/component
technique: oasys-userpanel-image-requesturi-replace-traversal-read
aliases:
- oasys 任意文件读取
- UserpanelController image
- ProcedureController image
- requestURI replace 穿越
- image..// 重组穿越
- oa_system 文件读取
tags:
- java
- springboot
- arbitrary-file-read
- path-traversal
- oasys
- oa
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V787
  verified_at: '2026-11-14T22:32:46+08:00'
  notes: 已对照原文与全部图重核并修正：image() 取 requestURI→URLDecoder.decode→replace('/image','')→new File(rootpath,path)（图26）、rootpath @PostConstruct 推导（图25）、Userpanel/Procedure 两处同实现（原文文字）。放大图27确认实际 payload 为 /image// 后接多个 image..// 单元再接 DiskIdl.log；原卡『多重 /image/ 交叉重组』表述与旧 PoC 不成立（String.replace 一次删除全部，纯 /image/ 重复只会留下斜杠），已改写原理/PoC/变体为 image..// 单元删除后由残留 .. 与斜杠重组 ../，并注明原文截图仅见请求、未展示响应。未验证点：未本机复跑；需登录（图27带 JSESSIONID）；无版本号未设 affected_versions。dedup related（seeyon/hanvon 不同实现）非同链，dup-scan 无 pair。
---

## 一句话结论

oasys OA 的 `UserpanelController`（以及 `ProcedureController`，同一实现）提供 `image/**` 接口：从 `request.getRequestURI()` 取原始 URI、`replace("/image","")` 后与 `@PostConstruct` 里算出的 `rootpath` 用 `new File(rootpath, path)` 拼接并输出文件内容。`String.replace` 会一次删除所有 `/image` 子串，payload 需把 `..` 写成紧邻 `/image` 的片段（原文形如 `/image//` + 多个 `image..//` 单元）：每个 `/image` 匹配消耗「斜杠+image」，留下的斜杠与 `..` 重组成 `/..//`（即 `../`）序列，拼到 `DiskIdl.log` 前即可穿越到 Web 根之外读取服务器任意文件（原文请求读取 `DiskIdl.log`，截图仅见请求未展示响应）。

## 原理

- **路径来源与拼接**：`image(HttpServletRequest request)` 中
  `String startpath = new String(URLDecoder.decode(request.getRequestURI(), "utf-8"));`
  `String path = startpath.replace("/image", "");`
  `File f = new File(rootpath, path);` 随后 `FileInputStream` 读全文件写回响应。
  `rootpath` 由 `@PostConstruct` 用 `ResourceUtils.getURL("classpath:")` 推导（`/target/classes/` → `/static/image`）。
- **删除动作重组路径**：`String.replace("/image","")` 会把所有 `/image` 子串一次性删掉，并不是只删一层；漏洞点在于「删除包含路径分隔符的字符串」会让相邻字符重新拼接成新的路径语义。原文 payload 形如 `/image//` + `image..//` + `image..//` + … + `DiskIdl.log`：每个 `/image`（斜杠+image）被删掉后，它前面的斜杠与紧随其后的 `..` 就拼成 `/..`，连续叠加得到 `/../../..//DiskIdl.log` 这类路径。首段保留一个 `image` 路径段使容器路由（Tomcat 按规范化路径 `/image/...` 映射）仍命中 `image/**`；应用拿到的是 `getRequestURI()` 返回的未规范化原始串，`URLDecoder.decode` 后原样进入 `replace`，删除后才产生 `..` 段。
- **无归一化**：拼接后没有 `getCanonicalPath()` 前缀校验，也没有白名单，`..` 段原样交给文件系统解析。
- **两处相同实现**：`UserpanelController` 与 `ProcedureController`（`src/main/java/cn/gson/oasys/controller/user/UserpanelController.java`、`.../process/ProcedureController.java`）都存在，修复需两处同步。
- **危害**：读取服务器任意可读文件（配置、源码、密钥、日志），为后续利用提供凭据与路径情报；该接口仅需登录（部分环境可能未鉴权，原文直接带 JSESSIONID 访问）。

## 触发条件

- oasys 部署且 `image/**` 路由可访问（通常需登录会话；若配置放行则匿名）。
- 目标文件对应用进程可读（Windows/Linux 均可）。
- 无需写权限。

## 利用步骤

1. 登录任意账号，抓取任意 `image/**` 请求（如头像预览），确认路径被 `${rootpath}` 拼接。
2. 构造穿越：让 `..` 紧邻会被删除的 `/image` 片段，原文形式为 `/image//` 后接多个 `image..//` 单元再接 `DiskIdl.log`（`replace` 后剩余约 9~10 个 `..`，从 `rootpath` 上跳到根目录；层数按 `rootpath` 深度调整）。
3. 按目标系统改路径：Linux 读 `/etc/passwd`、应用 `application.properties`、`~/.ssh/id_rsa`；Windows 读 `win.ini`、`config` 目录。
4. 读取源码/配置获取数据库凭据、其它服务地址，扩大利用。

## PoC

```text
GET /image//image..//image..//image..//image..//image..//image..//image..//image..//image..//image..//DiskIdl.log HTTP/1.1
Host: target
Cookie: JSESSIONID=<任意登录会话>
```

（每个 `image..//` 单元里的 `/image` 被删除后，留下的 `..` 与相邻斜杠拼成 `../`，最终从 `rootpath` 上跳到根目录；原文截图只含请求行，未展示响应。）

## 变体与关联

- 变体：核心是让 `..` 紧邻被删除的 `/image` 片段（如 `image..//` 单元），层数按 `rootpath` 深度调整；`%2e%2e%2f` 等编码穿越未在原文验证。
- 关联：[[web-java-component-activeuc-meetingshow-downloaddocument-arbitrary-file-read]]（Java OA 下载接口穿越读文件）；[[web-generic-file-inclusion-base64-filename-traversal-download]]（下载接口穿越通法）。
- 边界：需登录；路径深度受 `rootpath` 层级与 OS 解析影响，按实际目录调整层数。

## 检测与防御

- 拼接后必须 `getCanonicalPath()` 并校验以 `rootpath` 前缀开头，拒绝 `..` 段；更彻底的做法是只按资源 id 查表返回文件，不接受路径。
- 不要用字符串 replace 做路径安全过滤（`replace("/image","")` 这类删除会重组出新语义）；按路径段拆分后逐段校验。
- 图片服务与业务应用分离，静态资源由专用服务/对象存储提供；接口鉴权并审计异常路径请求。
