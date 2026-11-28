---
id: web-generic-file-upload-yqexam-slicesave-trailing-dot-filemove-asp
title: .NET 考试系统 MyUpload.ashx 分片上传尾点绕过白名单：Path.GetExtension 空后缀跳过检查，File.Move 尾点落盘 .asp
type: scenario
domain: web
path: web/generic/file-upload
technique: dotnet-slicesave-trailing-dot-extension-filemove-bypass
aliases:
- MyUpload.ashx 白名单绕过
- YQExam 上传绕过
- SliceSave 尾点绕过
- hash 尾点空后缀
- Path.GetExtension 空后缀绕过
- yqdata 分片上传
tags:
- web
- dotnet
- ashx
- file-upload
- whitelist-bypass
- trailing-dot
- path-getextension
- filemove
- windows
- iis
- asp
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-14'
verification:
  verified_by: verifier-V710
  verified_at: '2026-11-14T00:04:43+08:00'
  notes: 已对照原文与全部22张截图核对：ProcessRequest/CommonSave/SliceSave/GetDocumentType/Finish 源码截图与原文代码一致；hash=1212.asp. 使 Path.GetExtension 返回空串、!sextenName.IsNullOrEmpty() 短路跳过 Any(Equals) 白名单；text2=hash+.yqdata 追加写入、ok=1 后 File.Move 去 .yqdata 得到尾点路径；PoC 请求(POST /Manage/Ajax/MyUpload.ashx?hash=1212.asp.&ok=1,fileenter/fileName 空字段/file=1.jpgsssss 内容111111)与响应 {"time":"2023/06/23 17:38:19","name":"/documentFiles/20230623/1212.asp..yqdata"}、浏览器访问 1212.asp 回显 111111 均与图22/21一致。修正两处：明确指出 fileName 字段必须存在且值为空串(字段缺失时 Request[fileName] 为 null,Path.GetExtension(null) 抛 ArgumentNullException)；IIS 脚本解析改为条件性表述。与金蝶尾点卡(web-generic-file-upload-kingdee-scpsupreghandler-dot-traversal)边界复核成立：金蝶为 Contains 空串命中+原始文件名 SaveAs+../穿越，本卡为 Any(Equals) 短路+hash 分片 .yqdata 暂存+File.Move 尾点归一化，产品/sink/参数/触发条件均不同，append_scenario 成立。未验证点：未本机复现；原文只验证 .asp 可访问回显 111111，未验证代码执行；未说明接口鉴权；原文未标注产品或组件受影响版本，未设 affected_versions；frontmatter 无 source_url(原文 https://xz.aliyun.com/news/12063)。
---

## 一句话结论

某 .NET 考试系统（YQExam 命名空间）的 `Manage/Ajax/MyUpload.ashx` 在 `hash` 非空时走分片保存 `SliceSave`：白名单校验取 `Path.GetExtension(hash)`，传 `hash=1212.asp.` 时因文件名以点结尾得到空后缀，`!sextenName.IsNullOrEmpty() && ...` 条件短路为假，白名单被跳过；数据先写入 `<hash>.yqdata`，再在 `ok=1` 时 `File.Move` 为「去掉 `.yqdata` 的路径 + 空 `fileName` 后缀」，得到以 `.` 结尾的文件名，Windows 落盘时剥离尾点，最终在 Web 目录落成可访问的 `1212.asp`，实现白名单上传绕过。

## 原理

- **入口分流**：`ProcessRequest` 取 `hash` 参数，为空则走 `CommonSave`（随机 GUID 命名，扩展名来自上传文件名并受白名单约束）；非空则走 `SliceSave`（分片/断点续传式保存，扩展名语义被打散到 `hash` 与 `fileName` 两个参数上）。
- **白名单检查的短路**：`SliceSave` 中 `string sextenName = Path.GetExtension(text);`（text 即 `hash`），随后
  `if (!sextenName.IsNullOrEmpty() && !PageClass.GetDocumentType().Any(x => x.Equals(sextenName, ...))) return "errorFile";`
  `Path.GetExtension("1212.asp.")` 对以点结尾的文件名返回空串 `""`（最后一个点之后没有字符，不算扩展名），`!sextenName.IsNullOrEmpty()` 为假，整个条件为假，白名单检查被跳过。校验对象是 `hash` 参数而不是最终落盘文件名，二者语义不一致是根因。
- **暂存与改名**：`text2 = hash + ".yqdata"`；目录为 `/{fileenter|documentFiles}/{yyyyMMdd}/`；`text6 = MapPath(text5)` 指向 `/documentFiles/20230623/1212.asp..yqdata`，上传内容以 `FileMode.Append` 追加写入。
- **落盘为脚本后缀**：`ok == "1"` 时才进入重命名分支；`fileName` 表单字段存在且值为空串时 `extension = Path.GetExtension("")` 为空串，`text7 = text6.Substring(0, text6.LastIndexOf(".")) + extension` 去掉 `.yqdata` 后得到 `/documentFiles/20230623/1212.asp.`——以点结尾。Windows 文件系统对文件名末尾的点和空格做归一化，`File.Move` 实际落盘为 `1212.asp`；若 IIS 启用 ASP/ASP.NET 脚本映射，`.asp` 会被当脚本解析（原文仅验证文件可访问并回显内容，未验证代码执行），`fileName` 里没有可检查的后缀，白名单形同虚设。
- 同一手法可换成 `hash=shell.aspx.`、`shell.ashx.` 等：`Path.GetExtension` 同样返回空串，最终落盘为对应的 IIS 可解析后缀。

## 触发条件

- 目标部署该考试系统，`Manage/Ajax/MyUpload.ashx` 可达，`documentFiles` 上传目录位于 Web 根下且可被外网访问。
- 请求带非空 `hash` 参数进入 `SliceSave` 分支；不设置 `action=query`（该值只做查询不写文件）；带 `ok=1` 触发 Move。
- 服务器为 Windows + IIS（依赖 Windows 对尾点的归一化与 IIS 对 `.asp`/`.aspx` 的脚本映射）；Linux 不复现。
- 原文未说明该接口的鉴权要求（通过备份文件获得源码后的灰盒测试），实战需按目标会话情况验证。

## 利用步骤

1. 确认 `MyUpload.ashx` 路径（源码中 `MyUpload : IHttpHandler` 挂在 `Manage/Ajax/` 下），准备 multipart 请求。
2. URL 参数构造为 `?hash=1212.asp.&ok=1`（hash 尾点用于跳过白名单，ok=1 触发放置）；不要带 `action=query`。
3. 表单字段按源码要求：`fileenter`（可为空）、`fileName`（字段必须存在且值为空串：既保留 `hash` 中的脚本后缀，又使 Move 时 `Path.GetExtension("")` 返回空；若字段缺失，`Request["fileName"]` 为 null，`Path.GetExtension(null)` 会抛 ArgumentNullException，Move 不执行）、`file`（filename 随意，如 `1.jpgsssss`，内容为 ASP 代码）。
4. 发送后响应 JSON 的 `name` 返回暂存路径，如 `/documentFiles/20230623/1212.asp..yqdata`，说明分片文件已写入。
5. 访问 `http://target/documentFiles/20230623/1212.asp` 验证落地：原文访问后返回上传内容 `111111`；替换为 ASP 代码即可作为 WebShell（是否执行取决于 IIS 是否启用 ASP/ASP.NET 脚本映射，原文未实际验证代码执行）。

## PoC

```http
POST /Manage/Ajax/MyUpload.ashx?hash=1212.asp.&ok=1 HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX

------WebKitFormBoundaryX
Content-Disposition: form-data; name="fileenter"

------WebKitFormBoundaryX
Content-Disposition: form-data; name="fileName"

------WebKitFormBoundaryX
Content-Disposition: form-data; name="file"; filename="1.jpgsssss"
Content-Type: application/octet-stream

111111
------WebKitFormBoundaryX--
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Server: Microsoft-IIS/10.0
X-Powered-By: ASP.NET

<script> top.window.location = '/Default.aspx?r='+Math.random(); </script>
{"time":"2023/06/23 17:38:19","name":"/documentFiles/20230623/1212.asp..yqdata"}
```

随后访问 `http://target/documentFiles/20230623/1212.asp`，原文回显上传的 `111111`，证明尾点文件名已归一化为 `.asp` 并落在 Web 可访问目录。

## 变体与关联

- 后缀变体：`hash=shell.aspx.`、`hash=shell.ashx.`、`hash=shell.asmx.` 等均因尾点使 `GetExtension` 返回空而绕过检查，落盘为对应 IIS 可解析类型。
- 字段变体：`fileName` 若携带 `.jpg` 等白名单后缀，Move 目标为 `1212.asp..jpg`（中间双点），也可利用；原文选择置空最直接。
- 关联：[[web-generic-file-upload-kingdee-scpsupreghandler-dot-traversal]]（同样利用 `GetExtension` 尾点空后缀 + Windows 尾点归一化，但金蝶为 `Contains` 白名单 + 原始文件名拼接 + `../` 穿越 + `SaveAs`，本卡为 `Any(Equals)` 白名单 + hash 分片暂存 + `File.Move` 改名，产品与 sink 不同）；[[web-generic-file-upload-extension-blacklist-trailing-space]]（尾空格使黑名单 equals 失配，属于文件名规范化类的同类思路）；[[web-generic-file-upload-weak-suffix-bypass]]（弱后缀校验的通用形态）。
- 检测视角：上传接口同时出现 `hash`/`ok`/`fileName` 多参数组合、响应 JSON 回显 `.yqdata` 暂存路径、随后同目录出现 `.asp/.aspx` 文件，是明显的分片上传滥用特征。

## 检测与防御

- **代码修复**：白名单校验必须针对「最终落盘文件名」而不是中间参数；对 `Path.GetExtension` 结果再校验非空与点在中间；拒绝以点/空格结尾的文件名；`File.Move` 前做 `Path.GetFullPath` 校验与白名单后缀复核。
- **部署加固**：上传目录禁止脚本执行（IIS 请求筛选/处理程序映射移除 `.asp/.aspx`）；上传文件随机名且不复用用户参数；对 `documentFiles` 目录做只读静态托管。
- **检测**：IIS 日志中出现 `MyUpload.ashx` 带 `hash=*.asp.` 的请求；上传目录出现脚本后缀文件；响应中回显 `..yqdata` 路径后紧接对同名 `.asp` 的访问。
- **边界**：原文只验证到 `.asp` 文件可访问，未验证 ASP 代码执行；若目标未启用 ASP/ASP.NET 或上传目录禁脚本，则降级为任意文件落地。
