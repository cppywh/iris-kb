---
id: web-java-component-zt-zip-unpack-identitynamemapper-zipslip
title: zt-zip 1.12 ZipUtil.unpack 目录穿越：IdentityNameMapper 原样返回条目名，解压可写任意路径（1.13 修复）
type: scenario
domain: web
path: web/java/component
technique: zt-zip-unpack-zipslip
aliases:
- zt-zip Zip Slip
- ZipUtil.unpack 目录穿越
- IdentityNameMapper
- zt-zip Unpacker process
- zt-zip 1.13 修复
tags:
- java
- zip-slip
- path-traversal
- arbitrary-write
- zt-zip
- file-upload
- component
cve: []
severity: high
confidence: high
affected_versions: zt-zip 1.12（原文测试版本；1.13 修复）
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V779
  verified_at: '2026-11-14T19:42:02+08:00'
  notes: 已读全部 21 图，按 01-10 核对 zt-zip 1.12 链：unpack→IdentityNameMapper.INSTANCE→Unpacker.process 的 new File(outputDir,name)+copy，iterate 断点中可见恶意条目名 ../passw...，1.13 修复为 indexOf(..)+canonicalPath 前缀校验，均与卡一致；affected_versions 按原文保留 1.12（1.13 修复）。未验证点：原文未展示实际落盘截图，未实际复现；无 sources/source_url。
---

## 一句话结论

应用使用 zt-zip 1.12 的 `ZipUtil.unpack(File zip, File outputDir)` 解压攻击者可控的压缩包时，默认 `IdentityNameMapper` 把 `zipEntry.getName()` 原样返回，`Unpacker.process` 直接以 `new File(outputDir, name)` 拼接并拷贝文件，条目名中的 `../` 可穿越输出目录写入任意可写路径。

## 原理

- **调用链**：`ZipUtil.unpack(File, File)` → `unpack(File, File, NameMapper)`（传入 `IdentityNameMapper.INSTANCE`）→ 构造 `ZipUtil.Unpacker(outputDir, mapper)` 作为 `ZipEntryCallback` → `ZipUtil.iterate(zip, callback)` → `Unpacker.process(InputStream, ZipEntry)`。
- **入口**：`Unpacker.process` 中 `String name = this.mapper.map(zipEntry.getName())`，随后 `File file = new File(this.outputDir, name)`；目录条目做 `forceMkdir`，普通条目 `forceMkdir(file.getParentFile())` 后 `FileUtils.copy(in, file)`。
- **为什么不安全**：`IdentityNameMapper.map(name)` 的语义就是原样返回，不做任何清理；`new File(parent, child)` 也不做边界校验，`..` 在文件系统解析时生效，写入落在 `outputDir` 之外。压缩包内条目名由攻击者完全控制，等于把攻击者数据直接当路径使用。
- **修复方式（1.13）**：在拼接后增加 canonical 校验——`name` 含 `..` 且 `file.getCanonicalPath()` 不以 `outputDir.getCanonicalPath()` 开头时抛 `ZipException`，拒绝离开目标目录的条目。1.12 及之前没有这段检查。
- **危害**：任意文件写入/覆盖。落点为 Web 根时可写 JSP/脚本形成 RCE，也可覆盖配置、计划任务、密钥文件等。

## 触发条件

- 应用引入 zt-zip 1.12（或更早、未含 canonical 校验的版本），并调用 `ZipUtil.unpack` 处理攻击者可控的 zip（上传、导入、备份恢复、插件/主题安装等）。
- 传入的 `outputDir` 与进程权限允许落点写入；若穿越目标在 Web 可解析目录或被其他进程消费，可进一步 RCE。
- 攻击者可构造含 `../` 条目名的 zip 并触发解压调用。

## 利用步骤

1. 确认依赖版本：`org.zeroturnaround:zt-zip:1.12`（或更早）；全局搜索 `ZipUtil.unpack(`、`ZipUtil.unpackEntry(` 等调用点。
2. 确认 zip 来源可控（上传接口、导入功能、远程下载后解压）与 `outputDir` 落点。
3. 生成恶意 zip：条目名用 `../` 逐级跳出，例如 `../../shell.jsp`；条目内容为 webshell 或目标配置文件。
4. 上传/触发解压，检查穿越落点是否生成文件；若落点是 Web 根，直接请求该文件验证执行。
5. 清理测试文件，记录依赖版本与修复版本（1.13）作为修复建议。

## PoC

构造恶意 zip（原文思路）：

```python
import zipfile

with zipfile.ZipFile("poc.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("../password", "poc")          # 写到 outputDir 的上级目录
    z.writestr("../../webapps/ROOT/shell.jsp", "poc")
```

受害代码（原文示例）：

```java
File zip = new File("upload/poc.zip");
File dir = new File("/opt/app/unzip");
ZipUtil.unpack(zip, dir);     // zt-zip 1.12：无 canonical 校验
```

1.13 的修复逻辑（原文修复截图）：

```java
if (name.indexOf("..") != -1 &&
    !file.getCanonicalPath().startsWith(outputDir.getCanonicalPath())) {
    throw new ZipException("The file " + name + " is trying to leave the target output directory");
}
```

## 变体与关联

- **自定义 NameMapper**：如果业务传入的 `NameMapper` 也原样返回条目名（或只做后缀过滤），同样触发；仅当 mapper 或调用方做了 canonical 校验才安全。
- **同类 sink**：`ZipUtil.unpackEntry`、`ZipUtil.unpack` 的其他重载、以及直接 `ZipFile.entries()` + `new File(dir, entry.getName())` 的手写解压。
- **关联**：[[web-generic-file-upload-zip-slip-webshell-write]]（Zip Slip 通用原理与 Web 根写马）、[[code-analysis-vuln-discovery-default-insecure-archive-extract-api]]（跨语言解压 sink 审计清单）、[[web-java-component-spring-integration-zip-cve-2018-1261-unziptransformer-zipslip]]（spring-integration-zip 依赖 zt-zip 的同类问题，走自己的 callback 同样未校验）。
- **边界**：升级到 1.13+、改用带 canonical 校验的封装、或解压前对条目名做 `..`/绝对路径/符号链接过滤后失效。

## 检测与防御

- **修复**：升级 zt-zip 到 1.13 及以上；无法升级时在调用前自行校验每个条目名（规范化后必须以目标目录为前缀，拒绝绝对路径与 `..`）。
- **防御**：解压目录使用低权限专用目录，禁止解压到 Web 根、配置目录、计划任务目录；上传的归档先在隔离目录解压，再按白名单移动到目标位置；校验 zip 条目类型（拒绝符号链接）。
- **检测**：代码/依赖扫描定位 zt-zip 1.12 及 `ZipUtil.unpack` 调用；解压目录外出现新文件；Web 根新增脚本文件、异常时间点文件写入；上传 zip 内条目名含 `../`。
