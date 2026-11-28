---
id: web-dotnet-deser-exchange-psserializer-targettype-convertto-xamlreader
title: Exchange PowerShell 后端 ProxyNotShell 反序列化：types.ps1xml 的 TargetTypeForDeserialization 经 ConvertTo/SerializationTypeConverter 到 BinaryFormatter，再用 XamlReader.Parse 执行
type: scenario
domain: web
path: web/dotnet/deserialization
technique: exchange-psserializer-targettype-convertto-serializationconverter-xamlreader
aliases:
- ProxyNotShell 反序列化
- Exchange PSSerializer 反序列化
- TargetTypeForDeserialization
- exchange.partial.types.ps1xml
- SerializationTypeConverter
- UnitySerializationHolder XamlReader
- CVE-2022-41082
tags:
- dotnet
- exchange
- powershell
- deserialization
- clixml
- psserializer
- xamlreader
- binaryformatter
- convertto
- type-confusion
- rce
cve:
- CVE-2022-41082
severity: critical
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V704
  verified_at: '2026-11-13T22:18:39+08:00'
  notes: 已对照原文与图01-11核对：PSSerializer/Deserializer/ReadOneObject→GetTargetTypeForDeserialization→LanguagePrimitives.ConvertTo 三 gadget（构造/Parse/自定义 TypeConverter）、图08 exchange.partial.types.ps1xml 中 System.Exception→Microsoft.Exchange.Data.SerializationTypeConverter、图09 DeserializeObject 由 ConvertTo/ConvertFrom 调用、图10 allowedTypes 含 System.UnitySerializationHolder、图11 CyberChef 解码出 UnitySerializationHolder→System.Windows.Markup.XamlReader（PresentationFramework 4.0.0.0）；CLIXML 骨架与原文一致。修正：UnitySerializationHolder 重建的是 XamlReader 的 Type 对象（GetTargetTypeForDeserialization 以 Value as Type 取用），卡内『实例』表述已改为『Type 对象』。CVE-2022-41082 为 ProxyNotShell 的 RCE 部分，与原文 Proxynotshell 链对应；原文未给受影响版本，未设置。未复跑。
---

## 一句话结论

Exchange PowerShell 后端把请求中的 XML 交给 `PSSerializer.Deserialize` 反序列化为 `PSObject`；反序列化器会读取对象在 `types.ps1xml` 中定义的 `TargetTypeForDeserialization` 标准成员，并用 `LanguagePrimitives.ConvertTo` 把该对象转换成这个类型。Exchange 在 `exchange.partial.types.ps1xml` 中给 `System.Exception` 注册了 `Microsoft.Exchange.Data.SerializationTypeConverter`，其 `ConvertTo/ConvertFrom` 会把 `SerializationData` 字节数组交给 BinaryFormatter（白名单含 `System.UnitySerializationHolder`）；用 `UnitySerializationHolder` 构造出 `System.Windows.Markup.XamlReader` 的 Type 对象后，下一轮递归就把该类型上的 `Parse(string)` 当作转换方法调用，解析攻击者 XAML（`ObjectDataProvider`+`Process.Start`）启动 powershell，形成 ProxyNotShell 的 RCE 链。

## 原理

- **入口与通用反序列化流程**：XML 进入后被 `PSSerializer.Deserialize(string)` 处理：`ReadOneObject` 用 `Deserializer` 重建对象；当 `targetTypeForDeserialization` 不为 null 时，`ReadOneObject` 调用 `LanguagePrimitives.ConvertTo(obj, targetTypeForDeserialization, ...)` 做类型转换。
- **TargetTypeForDeserialization 的来源**：`GetTargetTypeForDeserialization` → `GetPSStandardMember(..., "TargetTypeForDeserialization")` → `GetMemberCollection(PSMemberViewTypes.All, typeTable)`。因为用了 `All`，扩展成员（`types.ps1xml` 类型表）也参与查找；攻击者可以在 CLIXML 里构造一个带 `PSStandardMembers` 的对象，让这个成员返回攻击者指定的 Type（`PSMemberSet`/`PSMemberInfo` 由反序列化数据重建）。
- **ConvertTo 的三种转换 gadget**：`LanguagePrimitives.ConvertTo` 经 `FigureConversion` 选择转换器：
  1. `FigureConstructorConversion`：调用 `toType.GetConstructor(new[]{fromType})`，即“接受一个可控参数 public 构造函数”；
  2. `FigureParseConversion`：当 `fromType == string` 时反射调用 `toType.GetMethod("Parse", Static|Public, ..., new[]{string, IFormatProvider})`，即“静态 `Parse(string)`”；
  3. 自定义 `TypeConverter`：`types.ps1xml` 的 `<TypeConverter>` 指定后，经 `ConverterData.Invoke` 调用该转换器的 `ConvertTo/ConvertFrom`。
- **Exchange 的类型表**：在 `exchange.partial.types.ps1xml` 中，`System.Exception` 的 `SerializationData` 属性与 `TypeConverter` 都指向 `Microsoft.Exchange.Data.SerializationTypeConverter`。该转换器的 `ConvertTo/ConvertFrom` 统一调用 `DeserializeObject`。
- **SerializationTypeConverter → BinaryFormatter**：`DeserializeObject` 先 `CanConvert`，从 PSObject 的 `SerializationData` 属性取 `byte[]` 存入 `serializationData`；随后在 `MemoryStream` 上调用 `Deserialize`，即 `ExchangeBinaryFormatterFactory.CreateBinaryFormatter(..., allowedTypes, ...).Deserialize(stream)`，`allowedTypes` 白名单里包含 `System.UnitySerializationHolder`。
- **UnitySerializationHolder → XamlReader 类型**：`System.UnitySerializationHolder` 是 .NET 的“Unity 类型”序列化载体，可按 `UnityType.AssemblyName` 等字段重建一个 `Type` 对象。把它的 Data 指向 `System.Windows.Markup.XamlReader`（程序集 `PresentationFramework, Version=4.0.0.0`）后，反序列化得到的是 `System.Windows.Markup.XamlReader` 的 Type 对象（`GetTargetTypeForDeserialization` 以 `Value as Type` 取用），而不是普通对象。
- **第二轮递归 → Parse(string)**：`FormatInfoData` 的 `Type` 属性此时就是那个 `XamlReader` 的 Type 对象，而 `types.ps1xml` 中没有 `FormatInfoData` 的转换器，于是下一轮 `targetTypeForDeserialization` 落到该类型上；由于原对象是 string（`ToString` 内容），`FigureParseConversion` 调用 `XamlReader.Parse(string)`，解析其中的 XAML。XAML 里的 `ObjectDataProvider MethodName="Start"` + `sd:Process` + `ProcessStartInfo`（`FileName=powershell`、`Arguments=-e <base64>`）即执行命令。
- **为什么成立**：两个解析器（PSSerializer/CLIXML 和 XamlReader/XAML）都把输入当“可重建类型与调用方法”的代码/配置，而不是纯数据；加上 Exchange 的 types.ps1xml 与 BinaryFormatter 白名单，形成了从 XML 到任意类型的通道。
- **修复点**：微软引入 `UnitySerializationHolderSurrogateSelector`，在 `System.UnitySerializationHolder` 反序列化时校验目标类型，使 `XamlReader.Parse(string)` 不再能被这样调起。

## 触发条件

- 目标为存在该链的 Exchange 版本，且攻击者能把 CLIXML/XML 数据送到 PowerShell 后端反序列化入口（ProxyNotShell 场景中通常先经认证/SSRF 绕过访问 `/powershell` 等接口）。
- PowerShell 程序集与 Exchange 的 `types.ps1xml`、`SerializationTypeConverter` 已加载，BinaryFormatter 白名单未被收紧到排除 `UnitySerializationHolder`。
- 进程具备启动 powershell 子进程的权限（Exchange 后端通常满足）。
- 目标未打引入 `UnitySerializationHolderSurrogateSelector` 的补丁。

## 利用步骤

1. 确认目标 PowerShell 后端可达并接受 CLIXML；抓取正常请求，观察 `PSSerializer` 序列化格式（`<Obj>/<MS>/<TN>/<Props>` 等）。
2. 构造恶意 CLIXML：`Args` 中的 `-Identity:` 参数值是一个 `Microsoft.PowerShell.Commands.Internal.Format.FormatInfoData`，其 `Name=Type`、`TargetTypeForDeserialization` 为 `System.Exception`，并带 `SerializationData`（byte[]）。
3. 生成 `SerializationData`：用 BinaryFormatter 序列化一个 `System.UnitySerializationHolder`，其 UnityType/AssemblyName/Data 指向 `System.Windows.Markup.XamlReader`（`PresentationFramework, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35`）。
4. 在 `FormatInfoData` 的字符串内容（`ToString`）中放入 XAML：`ObjectDataProvider MethodName="Start"`、`ObjectInstance` 为 `sd:Process`，`ProcessStartInfo` 设 `FileName=powershell`、`Arguments=-e <base64命令>`。
5. 用改造过的 pypsrp/手工 HTTP 把该 XML 发给 Exchange PowerShell 后端；反序列化按“System.Exception → SerializationTypeConverter → BinaryFormatter → UnitySerializationHolder/XamlReader → Parse(XAML) → ObjectDataProvider”执行，命令以 Exchange 服务权限运行。
6. 观察回显/外带（DNS/HTTP）确认命令执行。

## PoC

原文给出的关键 CLIXML 结构（已裁剪为骨架，实际利用需完整 pypsrp 报文）：

```xml
<Obj N="Args" RefId="12">
  <LST>
    <Obj RefId="13">
      <MS>
        <S N="N">-Identity:</S>
        <Obj N="V" RefId="14">
          <TN RefId="2">
            <T>Microsoft.PowerShell.Commands.Internal.Format.FormatInfoData</T>
            <T>System.Object</T>
          </TN>
          <Props>
            <S N="Name">Type</S>
            <Obj N="TargetTypeForDeserialization">
              <TN>
                <T>System.Exception</T>
                <T>System.Object</T>
              </TN>
              <MS>
                <!-- BinaryFormatter(UnitySerializationHolder -> XamlReader) -->
                <BA N="SerializationData">AAEAAAD/////AQAAAAAAAAAEAQAAAB9TeXN0ZW0uVW5pdHlTZXJpYWxpemF0aW9uSG9sZGVy...</BA>
              </MS>
            </Obj>
          </Props>
          <S><![CDATA[
<ObjectDataProvider MethodName="Start" IsInitialLoadEnabled="False"
  xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
  xmlns:sd="clr-namespace:System.Diagnostics;assembly=System">
  <ObjectDataProvider.ObjectInstance>
    <sd:Process>
      <sd:Process.StartInfo>
        <sd:ProcessStartInfo Arguments="-e &lt;base64&gt;" FileName="powershell"/>
      </sd:Process.StartInfo>
    </sd:Process>
  </ObjectDataProvider.ObjectInstance>
</ObjectDataProvider>]]></S>
        </Obj>
      </MS>
    </Obj>
  </LST>
</Obj>
```

```text
SerializationData 解码（CyberChef From Base64）可见：
System.UnitySerializationHolder ... Data UnityType.AssemblyName ...
System.Windows.Markup.XamlReader ... XPresentationFramework, Version=4.0.0.0 ...
```

## 变体与关联

- **变体（其他 ConvertTo gadget）**：`FigureConstructorConversion`（可控参数的 public 构造函数）与自定义 `TypeConverter` 都可作为“把可控对象转换成危险类型”的入口；只要 types.ps1xml 为某类型注册了危险转换器即可。
- **变体（其他 Unity 类型载体）**：`UnitySerializationHolder` 可重建任意程序集内类型；除 `XamlReader` 外，还可寻找其它带静态 `Parse(string)` 或危险构造函数的类型。
- **变体（CVE-2023-21707）**：同一入口在 BinaryFormatter 白名单中还有 `GenericSidIdentity`（继承 `ClaimsIdentity`），经 `m_serializedClaims` 二次反序列化实现另一条 RCE，见 [[web-dotnet-deser-exchange-genericsididentity-claimsidentity-second-order]]。
- **关联**：[[web-dotnet-deser-psobject-clixml-psserializer-xamlreader]]（通用 PSObject/PSSerializer/XamlReader gadget，本卡补全 Exchange 的 TargetTypeForDeserialization→ConvertTo→SerializationTypeConverter 中间链）、[[web-dotnet-deser-xmlserializer-type-expandedwrapper-xamlreader-odp]]（另一条到 XamlReader/ObjectDataProvider 的路径）、[[web-dotnet-deser-losformatter-objectstateformatter-claims-identity-second-order]]（二次反序列化载体类）。
- **边界**：Exchange 已打 `UnitySerializationHolderSurrogateSelector` 补丁、BinaryFormatter 白名单移除 `UnitySerializationHolder`、或无法到达 PowerShell 反序列化入口时，本链不成立。

## 检测与防御

- **检测**：请求中出现 `PSSerializer`/CLIXML 结构（`<Obj>/<MS>/<TN>`）且含 `TargetTypeForDeserialization`、`System.UnitySerializationHolder`、`XamlReader`、`ObjectDataProvider`、`ProcessStartInfo` 等关键字；Exchange 后端进程异常启动 `powershell -e` 子进程；IIS/Exchange 日志中 `/powershell` 的异常 POST。
- **修复**：安装包含 `UnitySerializationHolderSurrogateSelector` 的 Exchange 安全更新；收紧 `ExchangeBinaryFormatterFactory` 的 allowedTypes，移除 `UnitySerializationHolder` 等可重建任意类型的条目；对 PSSerializer 输入做类型/成员白名单。
- **加固**：限制 `/powershell` 等管理接口的暴露面与访问来源；启用 AMSI/EDR 监控 powershell 编码命令；禁止不必要的 BinaryFormatter 使用。
