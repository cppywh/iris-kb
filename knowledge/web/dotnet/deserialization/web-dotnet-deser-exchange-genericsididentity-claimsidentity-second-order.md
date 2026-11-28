---
id: web-dotnet-deser-exchange-genericsididentity-claimsidentity-second-order
title: CVE-2023-21707：Exchange BinaryFormatter 白名单中的 GenericSidIdentity 继承 ClaimsIdentity，借 m_serializedClaims 二次反序列化 RCE
type: scenario
domain: web
path: web/dotnet/deserialization
technique: exchange-genericsididentity-claimsidentity-serializedclaims-second-order
aliases:
- CVE-2023-21707
- GenericSidIdentity gadget
- ClaimsIdentity m_serializedClaims
- Exchange BinaryFormatter 白名单
- ClaimsIdentity 二次反序列化
- OnDeserialized DeserializeClaims
- ProxyNotShell 补丁绕过
tags:
- dotnet
- exchange
- binaryformatter
- deserialization
- claimsidentity
- genericSidIdentity
- second-order
- rce
- whitelist
cve:
- CVE-2023-21707
severity: critical
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V704
  verified_at: '2026-11-13T22:18:41+08:00'
  notes: 已对照原文与图12-13核对：图12 allowedTypes 含 Microsoft.Exchange.Security.Authentication.GenericSidIdentity，图13 继承链 GenericSidIdentity→ClientSecurityContextIdentity→GenericIdentity→ClaimsIdentity；ClaimsIdentity.OnDeserialized→DeserializeClaims 的 Base64→new BinaryFormatter().Deserialize 源码与原文一致。CVE-2023-21707 编号与链对应无串位。原文明确『这里就不贴代码了』、未给可运行 PoC，卡内 PoC 仅为结构示意并已标注，confidence medium 保留；该链成立依赖 GenericSidIdentity 不走 ISerializable 提前返回分支，卡内触发条件已注明。原文未给受影响版本，未设置。未复跑。
---

## 一句话结论

Exchange 在修复 ProxyNotShell 后仍把 `Microsoft.Exchange.Security.Authentication.GenericSidIdentity` 保留在 BinaryFormatter 的 `allowedTypes` 白名单里；该类继承 `ClaimsIdentity`，而 `ClaimsIdentity` 的 `[OnDeserialized]` 回调会取出 `m_serializedClaims` 字符串、Base64 解码后用 `new BinaryFormatter().Deserialize(...)` 反序列化其中的 `List<Claim>`——攻击者用 ysoserial 生成内层 payload、反射写入 `GenericSidIdentity.m_serializedClaims`，再把整个对象 BinaryFormatter 序列化进 `System.Exception.SerializationData`，即可在同一 Exchange PowerShell 入口完成二次反序列化 RCE（CVE-2023-21707）。

## 原理

- **外层入口与 ProxyNotShell 相同**：Exchange PowerShell 后端把请求 XML 交给 PSSerializer，反序列化过程中 `System.Exception` 的 `SerializationData`（byte[]）被 `Microsoft.Exchange.Data.SerializationTypeConverter.DeserializeObject` 送进 `ExchangeBinaryFormatterFactory.CreateBinaryFormatter(..., allowedTypes, ...)` 的 BinaryFormatter；`allowedTypes` 是 Exchange 维护的类型白名单。
- **白名单里的可疑类型**：白名单中包含 `Microsoft.Exchange.Security.Authentication.GenericSidIdentity`。其继承链为 `GenericSidIdentity` → `ClientSecurityContextIdentity` → `GenericIdentity` → `System.Security.Claims.ClaimsIdentity`，因此它天然继承 `ClaimsIdentity` 的反序列化行为。
- **ClaimsIdentity 的二次反序列化**：`ClaimsIdentity` 实现自定义反序列化，并在 `[OnDeserialized] OnDeserializedMethod` 中检查 `m_serializedClaims`：
  ```csharp
  if (!string.IsNullOrEmpty(this.m_serializedClaims)) {
      this.DeserializeClaims(this.m_serializedClaims);
      this.m_serializedClaims = null;
  }
  ```
  `DeserializeClaims` 直接 `Convert.FromBase64String(serializedClaims)` 后在 `MemoryStream` 上 `new BinaryFormatter().Deserialize(memoryStream, null, false)`，把结果转成 `List<Claim>`。
- **为什么能 RCE**：内层 BinaryFormatter 不受 Exchange 外层 `allowedTypes` 白名单约束（`DeserializeClaims` 里是 `new BinaryFormatter()` 的默认用法），因此可以放入任意 ysoserial.net gadget（如 TextFormattingRunProperties/ObjectDataProvider 等）执行命令；外层只要能让一个白名单内的 `GenericSidIdentity` 实例在反序列化时带着攻击者的 `m_serializedClaims` 即可。
- **构造方式**：先用 ysoserial 生成目标 gadget 的 BinaryFormatter 序列化字节，Base64 编码；通过反射创建 `GenericSidIdentity` 实例并把 `m_serializedClaims` 设为该 Base64 字符串；再用 BinaryFormatter 序列化这个 `GenericSidIdentity`，把结果写入 `System.Exception` 的 `SerializationData`，套进与 ProxyNotShell 相同的 CLIXML/PSSerializer 报文。外层 BinaryFormatter 反序列化 `GenericSidIdentity` 时触发 `OnDeserialized`，进入内层 BinaryFormatter 完成 RCE。
- **与修复的关系**：该链针对 Exchange 对 ProxyNotShell 的修补（限制 `UnitySerializationHolder` 等）而出现，说明“白名单里只要含有一个自身带二次反序列化回调的 ISerializable 类型，白名单就等价于放开内层 BinaryFormatter”。
- **证据边界**：原文给出白名单截图、继承关系与 `ClaimsIdentity` 源码截图，但明确“这里就不贴代码了”，未提供可直接运行的生成脚本；具体可用的内层 gadget 取决于目标 .NET/程序集版本。

## 触发条件

- 目标 Exchange 版本在该 CVE 影响范围内（BinaryFormatter `allowedTypes` 含 `GenericSidIdentity`，且未加后续补丁）。
- 攻击者能把 CLIXML/XML 送到 Exchange PowerShell 后端的反序列化入口（同 ProxyNotShell 的访问条件：认证或前置 SSRF 绕过）。
- 目标进程可加载并执行内层 gadget 所需的程序集（ysoserial 常用 TFRP/ObjectDataProvider 链依赖 .NET Framework 组件）。
- `ClaimsIdentity` 的 `m_serializedClaims` 在反序列化时确实被保留并进入 `DeserializeClaims`（未实现 `ISerializable` 分支提前返回）。

## 利用步骤

1. 用 ysoserial.net 生成内层 BinaryFormatter payload（例如 `TextFormattingRunProperties` 或 `ObjectDataProvider` 执行 powershell），得到字节后 Base64 编码。
2. 通过反射创建 `Microsoft.Exchange.Security.Authentication.GenericSidIdentity` 实例（需加载 Exchange 程序集），把私有字段 `m_serializedClaims` 设为上一步的 Base64 字符串。
3. 用 BinaryFormatter 序列化该 `GenericSidIdentity`，得到外层字节。
4. 把外层字节放入 `System.Exception` 的 `SerializationData`（byte[]），沿用 ProxyNotShell 的 CLIXML 结构（`FormatInfoData.TargetTypeForDeserialization = System.Exception`）构造请求。
5. 发送到 Exchange PowerShell 后端；外层 BinaryFormatter 反序列化 `GenericSidIdentity` → `ClaimsIdentity.OnDeserialized` → `DeserializeClaims` → 内层 BinaryFormatter → 命令执行。
6. 通过 DNS/HTTP 外带或子进程行为确认 RCE。

## PoC

原文未给出可运行 PoC（明确“这里就不贴代码了”）；生成结构示意：

```csharp
// 1) 内层：ysoserial.net 生成（示例命令行）
//    ysoserial.exe -g TextFormattingRunProperties -f BinaryFormatter -c "powershell -e <b64>" -o base64
string innerB64 = "<ysoserial 输出的 Base64>";

// 2) 反射构造 GenericSidIdentity 并写入 m_serializedClaims
var asm = Assembly.Load("Microsoft.Exchange.Security"); // 名称以目标为准
var t = asm.GetType("Microsoft.Exchange.Security.Authentication.GenericSidIdentity");
var id = Activator.CreateInstance(t, nonPublic: true);
t.GetField("m_serializedClaims", BindingFlags.NonPublic | BindingFlags.Instance)
 .SetValue(id, innerB64);

// 3) 外层 BinaryFormatter 序列化，写入 System.Exception.SerializationData
var ms = new MemoryStream();
new BinaryFormatter().Serialize(ms, id);
byte[] outer = ms.ToArray();   // 放入 <BA N="SerializationData">...</BA>
```

```text
外层报文与 ProxyNotShell 相同：
FormatInfoData.TargetTypeForDeserialization = System.Exception
System.Exception.SerializationData = BinaryFormatter(GenericSidIdentity{m_serializedClaims=Base64(inner gadget)})
```

## 变体与关联

- **变体（其他白名单载体）**：白名单中任何继承 `ClaimsIdentity`/`WindowsIdentity`/`RolePrincipal` 或实现自定义反序列化回调的类型，都可能成为二次反序列化载体；审计 `allowedTypes` 时应逐个检查继承链与 `[OnDeserialized]`/`ISerializable` 构造函数。
- **变体（其他外层 formatter）**：同类载体在 LosFormatter/ObjectStateFormatter/ViewState 场景同样可用，见 [[web-dotnet-deser-losformatter-objectstateformatter-claims-identity-second-order]]。
- **关联**：[[web-dotnet-deser-exchange-psserializer-targettype-convertto-xamlreader]]（同一入口的 ProxyNotShell 链与本卡共用外层 SerializationTypeConverter→BinaryFormatter）、[[web-dotnet-deser-binaryformatter-serializationbinder-bypass]]（BinaryFormatter 白名单/SerializationBinder 绕过的通用思路）。
- **边界**：Exchange 后续补丁移除 `GenericSidIdentity` 或对 `ClaimsIdentity` 的 `m_serializedClaims` 做限制、内层 gadget 所需程序集不存在、或无法到达 PowerShell 反序列化入口时，本链不成立。

## 检测与防御

- **检测**：CLIXML 中出现 `GenericSidIdentity`、`System.Exception` + `SerializationData`、Base64 中的 `ClaimsIdentity`/`m_serializedClaims` 特征；Exchange 进程启动 powershell/cmd 子进程；BinaryFormatter 反序列化异常与 AMSI 告警。
- **修复**：安装 CVE-2023-21707 对应 Exchange 安全更新；从 `allowedTypes` 中移除 `GenericSidIdentity` 等带二次反序列化回调的类型；禁止在 BinaryFormatter 白名单中保留任何 `ISerializable`/`[OnDeserialized]` 载体。
- **加固**：彻底禁用 BinaryFormatter（.NET 5+ 默认禁用；Framework 用 `SerializationBinder`/`AppDomain.AssemblyResolve` 限制）；限制 `/powershell` 暴露面；EDR 监控 Exchange 子进程与编码命令。
