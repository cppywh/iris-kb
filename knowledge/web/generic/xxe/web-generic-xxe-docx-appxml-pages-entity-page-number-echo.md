---
id: web-generic-xxe-docx-appxml-pages-entity-page-number-echo
title: DOCX XXE 绕过 document.xml 关键字检测：在 docProps/app.xml 的 Pages 字段注入实体，经预览/转 PDF 页码回显读文件
type: scenario
domain: web
path: web/generic/xxe
technique: docx-appxml-pages-entity-page-number-echo
aliases:
- docx XXE
- docProps/app.xml
- Pages 实体注入
- 页码回显
- document.xml 关键字绕过
- LibreOffice docx XXE
- 特殊格式 XXE
tags:
- xxe
- docx
- ooxml
- file-upload
- file-read
- libreoffice
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V827
  verified_at: '2026-11-15T19:35:26+08:00'
  notes: 已对照原文与14张截图核对：docx=ZIP+XML（图1/2 document.xml 的 <w:t> 注入位点）、document.xml 常规 XXE 与 opencats 回显 /etc/passwd（图3）、PDF 页码回显（图4）与 docProps/app.xml 的 <Pages>1</Pages>（图5）均与原文一致；app.xml Pages 注入绕过 document.xml 关键字检测的链路与原文叙述一致（原文未给出 app.xml 具体 payload，卡片按同构 DOCTYPE/ENTITY 构造，confidence medium 合理）。dedup 最高候选 ooxml-container-upload 为 related/new（该卡为 OOXML XXE 总览，未覆盖 app.xml Pages 绕过与页码回显）。非组件类无版本；无 CVE。未验证点：未复现上传转换环境，app.xml 注入 payload 为按原文思路构造。
---

## 一句话结论

docx 本质是 ZIP + 多份 XML，在线预览/转 PDF 服务通常只把 `word/document.xml` 当作文本入口；当该部件被关键词过滤或禁用实体解析时，可把 `<!DOCTYPE>`/`<!ENTITY>` 加到 `docProps/app.xml`，在 `<Pages>&xxe;</Pages>` 引用实体；LibreOffice 系转换器会把 Pages 渲染成页码，外部实体读到的文件内容就出现在页数位置，形成回显式任意文件读取。

## 原理

- **docx 的多 XML 部件**：解压 `.docx` 得到 `[Content_Types].xml`、`word/document.xml`、`docProps/app.xml`、`docProps/core.xml` 等；正文内容在 `word/document.xml` 的 `<w:t>` 中，而文档属性在 `docProps/app.xml` 中。
- **常规注入点**：在 `document.xml` 的 XML 声明后加 `<!DOCTYPE test [<!ENTITY test SYSTEM 'file:///etc/passwd'>]>`，把 `<w:t>` 内容改成 `&test;`，重新打包成 docx。该方式在 LibreOffice 解析时展开实体并显示文件内容；微软 Word 不解析此类外部实体，因此需要目标使用 LibreOffice/unoconv 等转换链。
- **被过滤后的绕过点**：若防护只检测 `document.xml` 内的 `DOCTYPE`/`ENTITY` 或直接禁用该部件实体，`docProps/app.xml` 往往未被覆盖。`app.xml` 的 `<Pages>` 是页数属性，在线预览/转 PDF 的页码显示会读取并渲染该值。
- **回显机制**：在 `app.xml` 顶部插入 DOCTYPE/ENTITY，把 `<Pages>1</Pages>` 改为 `<Pages>&xxe;</Pages>`；转换器展开实体后，页码位置显示 file:// 读到的文件内容，攻击者通过预览页面/生成的 PDF 读取。
- **成立条件**：解析器未禁用外部实体与外部 DTD；`app.xml` 被解析且 Pages 值参与渲染；上传/预览链路可访问攻击者构造的文档。

## 触发条件

- 存在 docx 上传与在线预览/转 PDF/缩略图等后端解析，解析器为 LibreOffice 系或未加固的 XML 解析器。
- `document.xml` 的 XXE 已被过滤（关键字检查或禁用实体），但 `docProps/app.xml` 未做同样处理。
- 预览/转换结果对攻击者可读（页面显示页码或可下载 PDF）。
- 目标文件系统存在可读文件（如 `/etc/passwd`、flag、应用配置）。

## 利用步骤

1. 上传正常 docx 确认存在预览/转 PDF 行为，记录页码显示位置。
2. 解压 docx，编辑 `docProps/app.xml`：在 XML 声明后加 `<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`，把 `<Pages>1</Pages>` 改成 `<Pages>&xxe;</Pages>`。
3. 重新打包为 docx（保持 ZIP 结构与文件名），上传并触发预览/转换。
4. 观察页码位置：若显示文件内容即成功；无回显时改用 DNS/HTTP 外部实体确认 XXE 可达，或换 `word/document.xml` 注入点。
5. 将 file:// 路径替换为目标敏感文件；内容含特殊字符导致 XML/页码渲染异常时，可先读较短文件或使用可编码的实体方式。

## PoC

`docProps/app.xml` 关键片段：

```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Pages>&xxe;</Pages>
</Properties>
```

对照的 `word/document.xml` 注入（LibreOffice 可解析）：

```xml
<!DOCTYPE test [<!ENTITY test SYSTEM 'file:///etc/passwd'>]>
<w:t>&test;</w:t>
```

## 变体与关联

- 变体：`docProps/core.xml` 等其它文档属性部件同样可尝试注入；若预览渲染标题/作者等属性，也可作为回显点。
- 变体：`document.xml` 可用时直接注入 `<w:t>&test;</w:t>`；微软 Word 不解析外部实体，需要 LibreOffice 系解析链。
- 关联：[[web-generic-xxe-ooxml-container-upload]]（OOXML 容器上传 XXE 总览，本卡为其 app.xml Pages 过滤绕过与页码回显的具体实例）；[[web-generic-xxe-svg-upload-inband-file-read]]（图片格式即 XML 的回显读文件）；[[web-generic-file-inclusion-libreoffice-ole-link-odt-external-file-read]]（另一条 LibreOffice 文档外部文件读取链）。

## 检测与防御

- 防御：docx 解析前校验 ZIP 结构并拒绝/剥离所有 XML 部件的 `DOCTYPE`、`ENTITY`；解析器关闭外部实体与外部 DTD（LibreOffice 转换放在无敏感文件、无出网的沙箱中）；在线预览/转码服务使用专用低权限容器。
- 检测：上传 docx 的各 XML 部件中出现 `DOCTYPE`/`ENTITY`/`SYSTEM`（尤其 `docProps/app.xml`）；预览/转 PDF 时 soffice 进程访问 `/etc/passwd`、flag 等敏感路径；转换输出/日志中出现异常文件内容或 DNS/HTTP 外联。
- 排查：对上传目录中 docx 批量解包扫描 XML 部件；检查文档属性 Pages/标题等字段是否含实体引用。
