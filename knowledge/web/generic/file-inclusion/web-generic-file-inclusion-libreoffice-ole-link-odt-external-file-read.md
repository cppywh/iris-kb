---
id: web-generic-file-inclusion-libreoffice-ole-link-odt-external-file-read
title: LibreOffice OLE 外部链接读文件：ODT content.xml 的 xlink:href 指向本地文件，text:section-source 整文件嵌入回显
type: scenario
domain: web
path: web/generic/file-inclusion
technique: libreoffice-ole-link-external-file-read
aliases:
- LibreOffice OLE 读文件
- OLE Link to file
- xlink:href 本地文件
- text:section-source
- ODT 外部链接
- 文档转换任意文件读取
tags:
- file-read
- libreoffice
- odt
- ole
- document-conversion
- xlink
- file-upload
- lfi
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V827
  verified_at: '2026-11-15T19:35:29+08:00'
  notes: 已对照原文与14张截图核对：Insert OLE Object → Create from file + Link to file（图7/8）选 /etc/passwd 后文档内嵌内容（图9）；先存 odt 再改扩展名 docx、ZIP 内 content.xml（图10/11）的 draw:object xlink:href=../../../../../../../../etc/passwd、xlink:type/show/actuate 与原文一致；默认只显示有限行（图12 部分 flag），改用 text:section + text:section-source 后完整读出 Securinets{1t_was_So_easy!!!}（图13）与卡片 PoC 一致。dedup 候选 ssrf-docx-converter/document-preview-libreoffice 均 new/非同链。非组件类无版本。未验证点：未复现转换环境。
---

## 一句话结论

LibreOffice 打开/转换文档时会解析 OLE 对象的外部文件链接（Insert OLE Object → Create from file + Link to file）：构造 ODT 后在 `content.xml` 写入 `draw:object xlink:href="../../../../../../etc/passwd" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"`，转换/预览时即读取本地文件；默认 OLE 嵌入只显示有限行，改用 `text:section` + `text:section-source` 可把整个文件嵌入，完整读出 `/flag` 等内容。

## 原理

- **OLE 外部链接**：ODT（OpenDocument Text）本质是 ZIP，正文在 `content.xml`。LibreOffice 支持插入 OLE 对象并选择「Link to file」，文档里保存的是指向外部文件/URL 的引用（`xlink:href`），打开或转换文档时按 `xlink:actuate="onLoad"` 自动解析并嵌入内容。
- **路径可控**：`xlink:href` 可以是相对路径（如 `../../../../../../etc/passwd`）或 `file://` 本地路径，LibreOffice 进程以自身权限读取文件，把内容作为对象内容嵌入文档；在「Word 转 PDF/在线预览」等使用 LibreOffice 的服务端场景中，转换结果可被攻击者看到。
- **操作路径**：在 LibreOffice 中插入 OLE 对象、选择 Create from file、勾选 Link to file，即可生成带外部链接的文档；先保存为 `.odt`（不能直接存 docx），再把扩展名改成 `.docx` 绕过上传白名单，文件仍是 ZIP，只是扩展名不同。
- **行数限制与绕过**：OLE 对象默认只显示部分行（文章读取 flag 时只显示前几行）；手工编辑 `content.xml`，用 `text:section` + `text:section-source`（`xlink:type="simple"`、`xlink:show="embed"`、`xlink:actuate="onLoad"`）可把整个外部文件作为 section 嵌入，突破行数限制。
- **成立条件**：服务端使用 LibreOffice 系转换/预览且允许外部链接更新；上传校验只按扩展名/MIME；目标文件对 soffice 进程可读；转换输出（PDF/预览）返回给攻击者。

## 触发条件

- 存在 docx/odt 上传与 LibreOffice 预览/转 PDF 服务（很多在线转换站点即如此）。
- LibreOffice 转换时未禁用外部链接/未设置「不更新链接」，且允许读取本地相对/绝对路径。
- 攻击者能获得转换结果（页面预览、下载 PDF）。
- 目标文件对运行 LibreOffice 的进程可读。

## 利用步骤

1. 用 LibreOffice 新建文档，Insert → Object → OLE Object → Create from file，选择目标文件（如 `/etc/passwd`），勾选 `Link to file`，确定后内容出现。
2. 另存为 `.odt`，再把扩展名改为 `.docx`（绕过只允许 docx 的上传校验）。
3. 将文件以 zip 打开，编辑 `content.xml`：找到 `draw:object` 的 `xlink:href`，改为目标路径（如 `../../../../../../etc/passwd` 或 `file:///flag`），需要完整读取时替换为 `text:section`/`text:section-source` 结构。
4. 重新打包上传，触发预览/转 PDF；查看页面内容或下载转换结果。
5. 若只显示有限行，使用 section-source 版本；路径按转换器的当前目录调整 `../` 层数。

## PoC

`content.xml` 中的 OLE 链接（由 LibreOffice 生成，可改 href）：

```xml
<draw:frame draw:style-name="fr1" draw:name="Object1" text:anchor-type="char"
            svg:width="16.999cm" svg:height="2.995cm" draw:z-index="0">
  <draw:object xlink:href="../../../../../../etc/passwd"
               xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>
  <draw:image xlink:href="./ObjectReplacements/Object 1"
              xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>
</draw:frame>
```

整文件嵌入（突破行数限制）：

```xml
<text:section text:name="string">
  <text:section-source xlink:href="../../../../../../flag"
                       xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>
</text:section>
```

## 变体与关联

- 变体：`xlink:href` 也可指向 HTTP(S) 地址，作为文档转换器的 SSRF/远程内容读取。
- 变体：ODT 之外，docx 中的 OLE 外部链接同样可能被 LibreOffice 解析，可按目标支持的格式构造。
- 关联：[[web-generic-ssrf-docx-converter-image-local-file-read]]（Markdown 转 docx 时图片路径读本地文件，同为文档转换器本地文件读取，但入口是图片 URL 而非 OLE 链接）；[[web-generic-xxe-ooxml-container-upload]]（docx 容器 XXE 读文件）；[[web-php-file-inclusion-file-wrapper-local-read]]（file:// 伪协议读文件）。

## 检测与防御

- 防御：服务端 LibreOffice 转换禁用外部链接更新（headless 转换时设置不加载外部链接/宏、使用 `-env:UserInstallation` 隔离配置并关闭链接更新），在无敏感文件、无出网的沙箱容器中运行；上传后校验真实类型并限制 ODT/docx 内外部引用。
- 检测：转换时 soffice 进程读取 `/etc/passwd`、`/flag`、应用配置等敏感路径；上传文档 `content.xml` 中出现 `xlink:href` 指向 `..`、`file://`、绝对路径或 `text:section-source`；转换结果中出现系统文件内容。
- 加固：文档转换服务低权限运行、只读挂载必要目录；对 `content.xml`/`document.xml` 做 XML 白名单校验并剥离外部引用。
