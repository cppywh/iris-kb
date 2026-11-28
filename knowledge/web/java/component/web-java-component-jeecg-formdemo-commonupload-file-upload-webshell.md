---
id: web-java-component-jeecg-formdemo-commonupload-file-upload-webshell
title: JEECG 遗留 jeecgFormDemoController commonUpload 附件上传 getshell：改后缀传入 JSP 马子获得服务器文件管理权限
type: scenario
domain: web
path: web/java/component
technique: jeecg-formdemo-commonupload-arbitrary-file-upload
aliases:
- JEECG 文件上传漏洞
- jeecgFormDemoController.do?commonUpload
- JEECG 传马
- JEECG getshell
- jeecgFormDemoController 任意文件上传
tags:
- java
- jeecg
- file-upload
- webshell
- rce
- legacy-component
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V736
  verified_at: '2026-11-14T06:49:31+08:00'
  notes: 已对照原文与图05/06核对：图05 为 jeecgFormDemoController.do?commonUpload 页面的「文件标题（3~50字符）/上传附件」表单，图06 为上传后 webshell 文件管理器浏览 /home /tmp /root 目录，证明上传→解析→文件管理链路闭合。原文仅一句『通过jeecg的通用文件上传传了个马子』，未给请求包、字段名与版本，卡内已注明字段以实际请求为准、confidence=medium，是否需登录/未授权原文未说明亦已在触发条件中保留。affected_versions 原文仅称『比较老的版本』，未设版本正确。dedup：相关候选为 jeewms cgUpload、通用 multipart filename→jsp/tomcat、uploadPicture 改名策略等其他产品/通用手法，非同一点位；同控制器 interfaceTest 卡为 CVE-2023-49442 fastjson，已在变体互引，不合并。未执行任何上传。frontmatter 无 sources/source_url（全库惯例）。
---

## 一句话结论

老版本 JEECG 随包保留的示例控制器 `jeecgFormDemoController.do?commonUpload` 提供附件上传演示功能，未对上传文件做扩展名白名单与安全重命名，把 JSP 等脚本文件以原后缀写入 Web 可访问的上传目录，访问返回路径即可执行代码；原文即通过该通用上传点传入 JSP 马子，随后用文件管理界面浏览服务器目录。

## 原理

- JEECG 低代码框架早期版本默认打包 demo 模块，`jeecgFormDemoController` 中的 `commonUpload` action 用于演示附件上传：接收 multipart 文件后交给通用上传工具落盘，并把可访问路径返回给前端。
- 该演示代码只完成“把文件存下来”，缺少生产上传点常见的扩展名白名单、内容校验或随机重命名；文件名原样保留，因此 `shell.jsp` 不会被改成不可执行后缀。
- 上传目录通常位于 Web 应用根路径之下（如 `/upload/`），Tomcat 等容器会把该目录下的 `.jsp` 当作 JSP 编译执行，于是“文件写入原语”直接升级为“任意代码执行”。
- 该问题长期存在的原因：demo 控制器不属于业务功能，版本升级或安全加固时容易被遗漏；很多系统只在页面层隐藏入口，接口本身仍可访问。

## 触发条件

- 目标运行老版本 JEECG/jeecg-boot，且 demo 模块未裁剪，`/jeecgFormDemoController.do?commonUpload` 可访问（原文环境是先经 SSO 拿到账号后打开上传页面，是否能未授权直连原文未说明）。
- 上传目录在 Web 根下可被 HTTP 访问，且容器解析上传的脚本后缀。
- 上传请求没有经过会改写文件名/后缀的 WAF 或上传组件。

## 利用步骤

1. 指纹识别 JEECG 后访问 `/jeecgFormDemoController.do?commonUpload`，页面显示「文件标题 / 上传附件」表单（原文截图）。
2. 先上传一个普通文件，记录返回的文件路径/URL 形态，确认上传目录位置。
3. 抓取上传请求，把 multipart 中的 `filename` 改为 `shell.jsp`（按需把 `Content-Type` 改成 `image/jpeg` 等常见类型规避前端校验），文件内容为 JSP 马子。
4. 请求响应返回的文件路径，确认 JSP 被解析；用 webshell 管理器连接后即可浏览服务器目录、执行命令（原文截图即为连上后的文件管理界面）。

## PoC

原文未给出完整请求包与表单字段名，最小复现按页面表单抓包改写（字段名以实际请求为准）：

```http
POST /jeecgFormDemoController.do?commonUpload HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="file"; filename="shell.jsp"
Content-Type: application/octet-stream

<JSP webshell 内容>
------boundary--
```

响应中通常带保存后的文件路径，直接请求该路径验证解析。

## 变体与关联

- 同一 `jeecgFormDemoController` 的 `interfaceTest` action 还存在 SSRF→fastjson 反序列化链（CVE-2023-49442），两者常在同一批老版本系统上并存：上传被拦截时可改走反序列化，反之亦然。
- 上传目录若存在解析漏洞或可写 `.jspx/.jspf` 等非常规脚本后缀，可绕过简单黑名单。
- “demo/测试控制器遗留上传”模式常见于低代码平台与国产 OA 组件，排查思路可复用。

## 检测与防御

- 删除或禁用 demo 模块与 `jeecgFormDemoController`，升级到已移除该控制器的版本。
- 上传点统一做扩展名白名单、随机重命名，并存储到非 Web 目录，下载走鉴权代理。
- 对 multipart 上传做内容检测，拦截脚本后缀与 JSP 特征；WAF 覆盖 `commonUpload` 路径下的 `.jsp` 文件名。
- 监控对 `/jeecgFormDemoController.do` 的访问以及上传目录中新出现的脚本文件。
