---
id: web-generic-xxe-java-parser-api-audit-seven-sinks
title: Java XXE 代码审计：七类 XML 解析器 API 的未加固 sink 识别与 setFeature 三件套修复
type: scenario
domain: web
path: web/generic/xxe
technique: java-xxe-parser-api-audit
aliases:
- Java XXE 审计
- XMLReader XXE
- SAXBuilder XXE
- SAXReader XXE
- SAXParserFactory XXE
- Digester XXE
- DocumentBuilderFactory XXE
- DocumentHelper XXE
- disallow-doctype-decl
- setXIncludeAware XInclude XXE
tags:
- xxe
- java
- code-audit
- documentbuilderfactory
- saxparserfactory
- saxreader
- saxbuilder
- digester
- dom4j
- xinclude
- parser-hardening
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V852
  verified_at: '2026-11-16T08:12:51+08:00'
  notes: 已对照原文与26张图核对：七类解析器漏洞/修复代码、Digester无回显、XInclude配置、dom4j 2.1.1版本级修复均与原文一致；原文为审计综述，无受影响版本区间，未set-versions
---

## 一句话结论

Java 项目审计 XXE 可以按七类常用 XML 解析器 API 逐一定位 sink：`XMLReaderFactory.createXMLReader`、JDOM `SAXBuilder`、dom4j `SAXReader`、`SAXParserFactory`、Apache Commons `Digester`、`DocumentBuilderFactory`（含 `setXIncludeAware(true)` 的 XInclude 变体）与 dom4j `DocumentHelper.parseText`；只要请求体被直接交给默认配置的解析器，就存在外部实体注入，修复统一为 `disallow-doctype-decl=true` + `external-general-entities=false` + `external-parameter-entities=false` 三件套（dom4j 至少升级到 2.1.1）。

## 原理

- **XXE 成立三条件**：解析了 XML、XML 内容外部可控、解析器未禁用外部实体。Java 自带的 JAXP/Xerces 系解析器默认允许 DOCTYPE 与外部实体，所以“new 一个默认解析器然后 parse 请求体”的代码就是漏洞。
- **审计视角的 sink 形态**：七类 API 的共同模式都是「无参/默认构造实例 + `parse/read/build(new InputSource(new StringReader(body)))`」，`body` 来自 `WebUtils.getRequestBody(request)` 之类的请求读取；有的接口还会把解析结果逐节点拼回响应，形成有回显文件读取。
- **各类解析器的细节**：
  - `XMLReader`（SAX2 驱动）：`XMLReaderFactory.createXMLReader()` 默认解析外部实体，`parse(InputSource)` 即触发；也可从 `SAXParserFactory.newSAXParser().getXMLReader()` 获得，配置同上。
  - `SAXBuilder`（JDOM）：`new SAXBuilder().build(InputSource)` 默认不设安全 feature，存在 XXE。
  - `SAXReader`（dom4j）：`new SAXReader().read(InputSource)` 默认不安全；修复用 `reader.setFeature(...)`。
  - `SAXParserFactory`：`newInstance().newSAXParser().parse(InputSource, DefaultHandler)` 默认不安全；修复在 factory 上 `setFeature(...)`。
  - `Digester`（Apache Commons）：`new Digester().parse(StringReader)` 默认解析外部实体；原文实测该类题目的 XXE **没有回显**，通常要改盲 XXE（参数实体 + 外部 DTD OOB）来利用。
  - `DocumentBuilderFactory`：`newInstance().newDocumentBuilder().parse(InputSource)` 默认不安全；业务一旦同时设置 `setXIncludeAware(true)` + `setNamespaceAware(true)` 支持 XInclude，即使后续按常规思路禁 DOCTYPE 测试不成立，仍可用 `<xi:include href="file:///...">` 读文件——修复时必须在 setFeature 之外把 XInclude 一并关闭或限制。
  - `DocumentHelper`（dom4j）：`DocumentHelper.parseText(body)` 是静态便捷入口，底层 dom4j 默认允许实体；**2.1.1 之前**可利用，升级到 2.1.1+ 后 ENTITY 被禁用，PoC 失效，这是该分支的版本级修复点。
- **统一修复原理**：`disallow-doctype-decl=true` 直接禁止 DTD 声明，几乎阻断所有实体攻击；业务确需 DTD 时，至少同时关闭 `external-general-entities` 与 `external-parameter-entities`（只关一项仍可被另一类实体绕过），并设置 `FEATURE_SECURE_PROCESSING`、`setExpandEntityReferences(false)`、`setXIncludeAware(false)`。对 SAXReader/SAXBuilder/XMLReader 等可直接 `setFeature` 同一组 SAX 特性 URI；DocumentBuilderFactory/SAXParserFactory 的 feature 名相同（`http://apache.org/xml/features/disallow-doctype-decl`、`http://xml.org/sax/features/external-general-entities`、`http://xml.org/sax/features/external-parameter-entities`）。
- **为什么“只过滤关键字”不够**：黑名单式检查 `<!DOCTYPE`/`<!ENTITY`/`SYSTEM` 可被编码、参数实体拆分、data URI 等方式绕过；审计时应把默认解析器实例本身视为 sink，检查的是安全 feature 的实际设置。

## 触发条件

- Java 代码存在上述任一解析器 API 的默认（或未加固）实例，且解析内容来自请求体、参数、上传文件等外部来源。
- 解析器未显式设置 `disallow-doctype-decl` 或未同时关闭外部一般实体/参数实体。
- 有回显路线：解析结果（节点文本、错误信息）会返回给客户端；无回显路线（Digester 等）：目标可出网做 OOB 或可通过报错/日志观察。

## 利用步骤

1. **搜 sink**：全局搜索 `XMLReaderFactory.createXMLReader`、`new SAXBuilder`、`new SAXReader`、`SAXParserFactory.newInstance`、`new Digester`、`DocumentBuilderFactory.newInstance`、`DocumentHelper.parseText`；跟进参数到请求读取点，确认内容可控。
2. **查配置**：看解析前是否调用 `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` 等三件套；`DocumentBuilderFactory` 额外看 `setXIncludeAware`、`setNamespaceAware`；`DocumentHelper` 看 dom4j 依赖版本是否 >= 2.1.1。
3. **发带内 PoC**：`<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`，POST 到对应接口，观察响应是否回显文件内容。
4. **无回显时改盲 XXE**：外部 DTD 参数实体把文件内容拼进外带 URL（见关联卡）；Digester 类接口优先按盲打处理。
5. **XInclude 场景**：`<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></root>`，用于解析器支持 XInclude 且 DOCTYPE 受限的接口。
6. **修复验证**：按三件套修复后重放相同 payload，应解析失败/不回显；确认项目内所有解析入口都走了统一的安全封装，避免某个工具类漏配。

## PoC

审计遇到漏洞代码的典型形态（以 SAXReader 为例，其余 API 同构）：

```java
String body = WebUtils.getRequestBody(request);
SAXReader reader = new SAXReader();
reader.read(new InputSource(new StringReader(body)));   // 默认配置解析外部实体，XXE
```

验证请求：

```http
POST /xxe/saxReader/vuln HTTP/1.1
Host: target
Content-Type: text/xml

<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE hack [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<root>&xxe;</root>
```

有回显接口响应中出现 `/etc/passwd` 内容；Digester 接口无回显时换盲 XXE 外带。

修复代码（三件套，七类 API 均按此设置）：

```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
xmlReader.setFeature("http://xml.org/sax/features/external-general-entities", false);
xmlReader.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
xmlReader.parse(new InputSource(new StringReader(body)));

SAXBuilder builder = new SAXBuilder();
builder.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
builder.setFeature("http://xml.org/sax/features/external-general-entities", false);
builder.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
builder.build(new InputSource(new StringReader(body)));

DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
DocumentBuilder db = dbf.newDocumentBuilder();
db.parse(new InputSource(new StringReader(body)));
```

dom4j `DocumentHelper.parseText` 分支的修复：升级 dom4j 到 2.1.1 及以上（该版本起禁用 ENTITY，不带 ENTITY 的 PoC 无法利用）。

## 变体与关联

- [[web-generic-xxe-inband-file-read-default-insecure]]：Java 解析器默认不安全导致有回显文件读取的通用场景（本卡补充七类 API 的审计定位与修复代码）。
- [[web-generic-xxe-oob-exfil]]：盲 XXE 的 OOB 外带（Digester 等无回显接口必需）。
- [[web-generic-xxe-xinclude-file-read-hidden-surface]]：XInclude 注入读文件（对应 DocumentBuilderFactory 的 `setXIncludeAware(true)` 分支）。
- [[web-generic-xxe-dom4j-parsemodxmlstr-inband-read]]：dom4j `DocumentHelper.parseText` 的实际漏洞案例。
- [[web-generic-xxe-soap-parameter-nested-xml-saxbuilder-oob]]：SAXBuilder 在 SOAP 二次解析里的盲打案例。
- 变体：修复三件套也适用于 `XMLReader`+`SAXParserFactory` 组合；若确实要支持 XInclude，应限制 include 的 href 协议与路径白名单，而不能只保留 `setXIncludeAware(true)`。
- 边界：解析器已设置 `disallow-doctype-decl`（且无 XInclude）、或 dom4j >= 2.1.1 时上述 DOCTYPE 类 payload 不成立；有回显依赖实体内容进入响应。

## 检测与防御

- 检测：代码审计命中上述 API 且请求体可控；解析器实例创建后没有对应 `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` 调用；`DocumentBuilderFactory` 既 `setXIncludeAware(true)` 又未禁用外部实体；请求体含 `<!DOCTYPE`、`<!ENTITY`、`SYSTEM`；响应出现系统文件特征或解析报错包含外部 URI。
- 修复：统一封装安全解析工厂（默认 `disallow-doctype-decl=true`，按需只放开必要特性）；DOM4J 升级 >= 2.1.1；关闭 XInclude 或限制 href；不要用黑名单关键词过滤代替安全 feature。
- 加固：只接受必要的 XML 接口、限制 file/http 协议与出网、Web 进程最小权限；对解析服务做超时/实体膨胀限制（防 billion laughs 类资源耗尽，不属于本卡利用面）。
