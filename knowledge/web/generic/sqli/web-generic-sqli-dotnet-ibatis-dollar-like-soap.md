---
id: web-generic-sqli-dotnet-ibatis-dollar-like-soap
title: .NET iBatis 映射 XML 用 $ 做 LIKE 拼接：WCF SOAP 接口 FindAllStudentByCondition 的 UserName 注入（$ 替换 vs
type: scenario
domain: web
path: web/generic/sqli
technique: dotnet-ibatis-dollar-like-soap-sqli
aliases:
- iBatis $ 注入
- iBatis LIKE 注入
- .NET iBatis SQL 注入
- $ 与
- FindAllStudentByCondition 注入
- SOAP sqlmap
tags:
- dotnet
- ibatis
- sqli
- soap
- wcf
- mssql
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V837
  verified_at: '2026-11-16T00:26:28+08:00'
  notes: '已对照原文核对：SystemUser.BatisMap.xml 的 FindAllStudentByCondition 用 UserID/UserName/ClassName LIKE ''%$...$%''（$ 纯替换、# 参数绑定），经 DoService 反射调用 BLLSystemUser.FindAllStudentByCondition，SOAP Params 的 UserName 加 * 后 sqlmap 以 UNION 跑通，截图确认 MSSQL 2008 且 current user is DBA: True；PoC 请求与 XML 片段一致。已把原文未出现的 sqlmap 具体 flag 改为示例命令表述。未验证点：未实际复现；无产品版本信息。'
---

## 一句话结论

iBatis 映射 XML 里 `#` 是参数绑定（按类型转义），`$` 是纯文本替换；当模糊查询写成 `LIKE '%$UserName$%'` 且参数从 SOAP/WCF 接口直达时，攻击者在 `UserName` 里闭合单引号即可注入，原文用 sqlmap 打通并确认后端为 MSSQL 2008、当前用户为 DBA。

## 原理

- **`#` 与 `$` 的语义差异**：iBatis.NET 的 `#value#` 会生成参数化占位符并由驱动做类型匹配/转义；`$value$` 只是把值原样替换进 SQL 文本（等价字符串拼接）。开发者为了 LIKE 模糊查询方便常误用 `$`，使注入防护失效。
- **注入点**：`SystemUser.BatisMap.xml` 的 `FindAllStudentByCondition` 用 `<isNotEmpty property="UserName"> (UserName LIKE '%$UserName$%') </isNotEmpty>`（同样还有 `UserID`、`ClassName`），`UserName` 来自客户端 JSON 参数，经 BLL/DAL 原样传入 `Mapper.Instance().QueryForList(stmtId, su)`。
- **调用链**：SilverLight 客户端 → `POST /WLService.svc`，`DoService` 根据 `BizName=USTCORi.WebLab.BLL.BLLSystemUser` 反射创建对象，按 `ActionName=FindAllStudentByCondition` 反射调用，`Params` 为 JSON 数组/对象；后端把 `UserName` 放进 iBatis 查询。
- **为什么能打通**：单引号在 `LIKE '%...%'` 的单引号上下文里闭合后即可追加 `UNION`/布尔/时间条件；原文在 `UserName` 后加 `*` 让 sqlmap 识别注入点，最终确认 `Microsoft SQL Server 2008` 且 `current user is DBA: True`。
- **危害**：任意读库（学生/教师/管理员表），DBA 权限下可进一步堆叠执行、读写文件或 XP_CMDSHELL（视权限与配置）。

## 触发条件

- 使用 iBatis.NET（或同类的 XML 映射框架）且模糊查询/动态条件用 `$` 拼接用户输入。
- 参数可从外部接口到达（本例 WCF SOAP `DoService` 的 `Params`）。
- 目标数据库为 MSSQL/MySQL 等支持对应注入语法的数据库；接口需要能通过 soap 请求调用（可能需要有效会话/Referer）。
- 前端过滤可绕过（本例前端只做界面限制，Burp 直接改 JSON）。

## 利用步骤

1. 反编译客户端/抓包定位 SOAP 接口（`ActionName`、`BizName`、`Params` 格式）。
2. 在 iBatis XML 中搜索 `$`/`LIKE`，定位 `FindAllStudentByCondition` 等使用 `%$...$%` 的语句。
3. 抓取「学生管理」查询请求，保存为 txt；在 `UserName` 值后加 `*` 标记注入点。
4. 用 sqlmap 加载请求（如 `sqlmap -r request.txt -p UserName`）；原文以 UNION 技术跑通，识别后端为 MSSQL 2008 且当前用户为 DBA。
5. 枚举库表/账号数据，确认 DBA 权限后评估进一步利用。

## PoC

```http
POST /WLService.svc HTTP/1.1
Content-Type: text/xml; charset=utf-8

<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><DoService><requestInfo>
<ActionName>FindAllStudentByCondition</ActionName>
<BizName>USTCORi.WebLab.BLL.BLLSystemUser</BizName>
<Params>[{"UserID":null,"UserName":"a'*","Role":3,"RoleName":null,"Password":null,"ClassID":0,"ClassName":null,"TeacherDelete":false}]</Params>
</requestInfo></DoService></s:Body></s:Envelope>
```

```xml
<!-- 漏洞语句（原文） -->
<select id="FindAllStudentByCondition" parameterClass="SystemUser" resultMap="FullResultMap" extends="FindAll">
  <dynamic>
    <isNotEmpty prepend="AND" property="UserID"> (UserID LIKE '%$UserID$%') </isNotEmpty>
    <isNotEmpty prepend="AND" property="UserName"> (UserName LIKE '%$UserName$%') </isNotEmpty>
    <isNotEmpty prepend="AND" property="ClassName"> (CI.ClassName LIKE '%$ClassName$%') </isNotEmpty>
  </dynamic>
  ORDER BY UserID ASC, LEN(UserID) ASC
</select>
```

## 变体与关联

- **变体**：`ORDER BY $sort$`、表名/列名 `$...$` 同样可注入；LIKE 注入也可用 `%` 与转义字符组合做布尔盲注。
- **变体**：Java iBatis/MyBatis 的 `${}` 与 `#{}` 是同一类问题（见 [[web-java-component-activeuc-exportusers-ibatis-dollar-sqli]]）。
- **关联**：同篇的登录响应篡改越权与 `.ashx` 任意上传卡片；[[code-analysis-sast-mybatis-mapper-sql-concat-sink-extraction]]（映射文件 sink 提取方法）。
- **边界**：若属性用 `#` 或框架开启参数绑定、或后端对参数做白名单/强类型校验，则无法注入；MSSQL 下 UNION 需要列数匹配。

## 检测与防御

- **防御**：iBatis XML 一律用 `#` 参数绑定；LIKE 查询用 `#UserName#` 配合 `%` 在参数侧拼（或数据库函数），禁止 `$` 接收外部输入；动态表名/排序用白名单。
- **加固**：最小权限数据库账号（不要 DBA）；WCF 接口做角色鉴权与输入校验；错误不回显。
- **检测**：映射 XML 中出现 `LIKE '%$`、`$` 包裹的用户可控字段；SOAP 请求 `Params` 含单引号、注释符、`UNION`/`SLEEP`/`WAITFOR`；sqlmap 特征 UA/请求频率；数据库错误日志。
