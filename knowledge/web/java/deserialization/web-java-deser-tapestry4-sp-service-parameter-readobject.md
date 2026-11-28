---
id: web-java-deser-tapestry4-sp-service-parameter-readobject
title: Apache Tapestry 4 sp 服务参数未授权反序列化：DataSqueezer 前缀解码进 SerializableAdaptor.readObject，默认 commons-beanutils 可起链
type: scenario
domain: web
path: web/java/deserialization
technique: tapestry4-sp-service-parameter-datasqueezer-readobject-deserialization
aliases:
- Tapestry4 RCE
- sp 参数反序列化
- Tapestry service parameter
- DataSqueezerImpl
- SerializableAdaptor
- Apache Tapestry 4 反序列化
tags:
- java
- deserialization
- tapestry
- readobject
- service-parameter
- commons-beanutils
- unauthenticated
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
affected_versions: Apache Tapestry 4（原文测试 tapestry-framework 4.1.6；官方说明 Tapestry 5.x 不受影响）
verification:
  verified_by: verifier-V826
  verified_at: '2026-11-15T19:12:42+08:00'
  notes: 已对照原文与全部 33 张图核对：Apache 公告（Tapestry 4 在 validate 前反序列化 sp、无需认证、5.x 不受影响、EOL）、ServiceConstants.PARAMETER=sp、LinkFactoryImpl.extractListenerParameters、DataSqueezerImpl offset=charAt(0)-33、adaptorByPrefix 46/57 为 SerializableAdaptor（57/Z 走 GZIP）、SerializableAdaptor readObject、DirectService/ExternalService/DirectEventService 调用点、Form jwcid 与 $Form 组件调试、POST sp=O... 弹计算器（响应 200）、默认依赖 commons-beanutils 1.7.0 与 seedids/component 指纹均与截图一致。affected_versions 按原文（Tapestry 4，测试 4.1.6，5.x 不受影响）已确认。原文无 CVE 编号，未猜。dedup 唯一 related 为 Jackrabbit RMI CB1（入口不同），dup-scan 无本卡 pair；PoC 未复跑。
---

## 一句话结论

Apache Tapestry 4 把请求里的 `sp`（service parameter）按首字符 `prefix-33` 查表选择解码器，其中索引 46/57 对应 `SerializableAdaptor`：去掉前缀后 Base64 解码（`Z` 前缀再 GZIP 解压）直接交给 `ObjectInputStream.readObject()`，这一步发生在页面 validate 之前、无需认证；攻击者只要目标页面存在可命中的 Form/DirectLink 组件（DirectService）或实现 IExternalPage（ExternalService），提交 `service=direct&component=$Form&sp=O<base64 序列化数据>` 即可触发反序列化 RCE。

## 原理

- **sp 的编码机制**：`ServiceConstants.PARAMETER = "sp"`，注释说明 service parameters 是「squeezed into strings」的对象，由 `DataSqueezer` 负责。`LinkFactoryImpl.extractListenerParameters(cycle)` 取 `cycle.getParameters("sp")` 后调用 `_dataSqueezer.unsqueeze(squeezed)`。
- **解码器选择**：`DataSqueezerImpl.unsqueeze(String)` 取 `int offset = string.charAt(0) - 33`，再 `adaptor = this._adaptorByPrefix[offset]`。索引 46 对应 `SerializableAdaptor`（字符 `O`），索引 57 对应包了 GZIP 的 `SerializableAdaptor`（字符 `Z`）。
- **反序列化 sink**：`SerializableAdaptor.unsqueeze` 去掉首字符后 `Base64.decodeBase64`，若前缀为 `Z` 则套 `GZIPInputStream`，最后 `new ResolvingObjectInputStream(this._resolver, is)` 调用 `readObject()`。即 `sp` 的值就是一段序列化对象的 Base64。
- **未授权触发路径**：`ExternalService.service()` 先取 page 并强转 `IExternalPage`，随后 `extractListenerParameters`；`DirectService.service()` 从 `component` 参数取组件（需实现 `IDirect`，如 `Form`、`DirectLink`）后同样调用 `extractListenerParameters`；`DirectEventService` 也有该调用（tabby 的 `service → extractListenerParameters` 图）。反序列化在页面方法执行前发生，因此不需要登录或业务校验。
- **组件条件**：`DirectService` 要求页面中存在 `jwcid="@Form"`/`@DirectLink` 之类组件，`component` 参数传组件 ID（匿名组件为 `$Form`）；`Form` 需允许提交 String 类型的 `sp`，否则参数转换报错。黑盒可从表单页 hidden 字段 `seedids`、`component` 与 HTML 中的 `jwcid` 判断 Tapestry 与组件 ID。
- **gadget**：Tapestry 4.1.6 默认依赖包含 commons-beanutils 1.7.0 等常用库（原文实际用 CommonsBeanutils gadget 起链）；gadget 取决于目标 classpath，可用 CB1/CC/其他本地可用链，之后回显、内存马按常规处理。

## 触发条件

- 目标使用 Apache Tapestry 4（EOL，官方不再修复；5.x 不受影响）。
- 存在可通过 URL 调用的 service：`service=direct` 且页面含 `IDirect` 组件（Form/DirectLink），或 `service=external` 且页面实现 `IExternalPage`，或 `DirectEventService` 路径可用。
- `sp` 参数能到达 `extractListenerParameters`（组件允许 String 输入、或 ExternalService 页面强转成功）。
- 目标 classpath 有可用反序列化 gadget（默认依赖 commons-beanutils 已足够常见）。

## 利用步骤

1. 指纹：页面 HTML/表单出现 `jwcid`、hidden `seedids`/`component`，或缺省 `/app` 路由样式，判断 Tapestry（首选 Tapestry 4）。
2. 找可直接触发的 service 与组件：构造 `?service=direct&page=<Page>&component=<id>`（匿名 Form 组件为 `$Form`），确认不报 `wrongComponentType`/`StaleSession`。
3. 用目标 classpath 中可用 gadget（commons-beanutils/CommonsCollections 等）生成序列化 payload。
4. 对 payload 做 Base64，前面加 `O`（或 GZIP 后 Base64 加 `Z`），作为 `sp` 提交：
   `POST /app` body：`component=%24Form&page=Form&service=direct&sp=O<base64>`。
5. 服务端在解析参数阶段 `readObject` 触发命令执行；后续可回显/注入内存马。

## PoC

```http
POST /app HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded
Content-Length: 1459

component=%24Form&page=Form&service=direct&sp=Or00ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1Z...（O + Base64(commons-beanutils gadget 序列化数据)）
```

关键语法：`sp` 首字符为解码器前缀（`O` = 46 → SerializableAdaptor，Base64；`Z` = 57 → SerializableAdaptor + GZIP），`dataSqueezer.unsqueeze` 内部即 `ObjectInputStream.readObject`。原文用该请求在 Tapestry 4.1.6 + Tomcat 环境弹出计算器（响应仍返回 200 页面，说明执行发生在参数解析阶段）。

## 变体与关联

- `ExternalService` 变体：`service=external&page=<实现 IExternalPage 的页面>&sp=...`，无需组件；若页面未实现接口会抛 `pageNotCompatible`，此时改走 DirectService。
- `DirectEventService` 同样调用 `extractListenerParameters`，可作为备选入口。
- `sp` 也可用于正常业务参数（如 `sp=ln` 等前缀非 O/Z 的值），注意区分；只有 O/Z 前缀进入反序列化。
- 关联：通用 Java 反序列化触发点与 gadget 选择见本目录其他卡片；commons-beanutils gadget 链复用现有 CB 链卡。

## 检测与防御

- 升级/迁移：Tapestry 4 已 EOL 不再修复，迁移到 Tapestry 5.x；无法迁移时在入口对 `sp` 做白名单（只允许预期数据类型）并禁用 SerializableAdaptor。
- 运行时：JVM 加 JEP 290 `ObjectInputFilter` 限制可反序列化类；WAF 拦截 `service=direct|external` 且 `sp` 以 `O`/`Z` 开头、Base64 解码后以 `AC ED`（Java 序列化魔数）开头的请求。
- 检测：请求体/查询串出现 `sp=O`/`sp=Z` 且长度较大的 Base64；`component=$Form` 等匿名组件 ID 配合 `service=direct`；java 进程异常加载 gadget 类。
- 加固：最小化 classpath 中的反序列化 gadget 库；不要把不可信输入交给任何 DataSqueezer 类解码。
