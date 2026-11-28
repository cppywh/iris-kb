---
id: web-java-component-onlyoffice-converter-ssrf-metadata
title: ONLYOFFICE 文档转换器 SSRF：auth/转换命令指定任意 URL，服务器拉取并转换为文档（可探测内网与云元数据）
type: scenario
domain: web
path: web/java/component
technique: onlyoffice-converter-arbitrary-url-fetch-ssrf
aliases:
- ONLYOFFICE SSRF
- OnlyOffice 转换器 SSRF
- CVE-2021-43449
- OnlyOffice 云元数据
- pwnlyoffice SSRF
tags:
- web
- onlyoffice
- ssrf
- converter
- cloud-metadata
- internal-network
- cve
cve:
- CVE-2021-43449
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: < 7.2（原文：7.2 版本发布修复）
verification:
  verified_by: verifier-V785
  verified_at: '2026-11-14T22:07:57+08:00'
  notes: 已对照原文核对：CVE-2021-43449对应auth WebSocket命令中的SSRF；原文以Burp Collaborator验证服务器出站拉取并生成含响应字符串的文档，并建议打169.254.169.254元数据，均与卡内一致；元数据窃取未端到端演示，confidence=medium合理。原文未给出完整可复用WS报文，卡内已标注字段名随版本调整。affected_versions按原文7.2修复标注。未执行PoC。
---

## 一句话结论

ONLYOFFICE Document Server 的文档转换器会按请求中给出的 URL 下载原始文档再转换，而该 URL 在 WebSocket 的 auth/打开命令中可被任意指定且不受 host/scheme 白名单限制；配合未授权的 `/websocket`（只需 docid 或直接构造转换请求），攻击者可让**服务器**去访问任意内网地址与云元数据服务（`http://169.254.169.254`），并把响应内容当成文档处理/返回——构成完整的 SSRF 原语（CVE-2021-43449）。

## 原理

- **转换架构**：文档管理系统把文档 URL 交给 Document Server，Document Server 的转换器（`x2t`）负责下载并转换格式。下载动作发生在服务端容器内，天然可访问 127.0.0.1、Docker 内网与云元数据地址，而外部攻击者不可达。
- **URL 来源可控**：WebSocket 正常连接时服务端会为原始文档生成签名 URL；在 auth/打开命令中，文档 URL（`openCmd.url` 等字段）由客户端消息提供，服务端未限定只允许文档管理器域名，也未禁止 `http://169.254.169.254`、内网 IP、`file://` 等（CVE-2021-43449 即 “auth” WebSocket 命令中的 SSRF）。
- **响应被当作文档处理**：转换器拉取 URL 后按目标格式解析；原文用 Burp Collaborator 做实验——指向 collaborator 的 URL 被请求后，服务器很快生成了包含 collaborator 返回字符串的文档，证明请求确实由服务器发出且响应内容回流到文档结果中。即使响应不是合法文档，也会以文本/错误形式保留部分内容。
- **危害**：探测/访问内网服务（wiki、admin 面板、Redis/数据库 HTTP 接口）、读取云元数据（AWS/GCP/Aliyun 的 169.254.169.254 凭据与实例信息）、以 Document Server 为跳板绕过网络边界；原文明确建议“打 169.254.169.254 看能否横向”，但元数据窃取未在文中端到端演示，故本卡置信度定为 medium。
- **与文档下载的关系**：同一个“服务端按 URL 取文档”的能力，正常用途是拉取文档管理器提供的文档；攻击者把它变成任意 URL 读取。Zip Slip RCE 链也依赖它把恶意 docx 从攻击者服务器拉进转换器。

## 触发条件

- Document Server 网络可达；WebSocket 未授权（CVE-2021-43447）或攻击者持有可用 JWT。
- 攻击者能指定文档 URL 字段（auth/转换命令）或通过工具（`pwnlyoffice -D <url>`）让服务器拉取。
- Document Server 容器可出网或可访问目标内网/元数据地址（默认 Docker 网络即可访问宿主/内网/169.254.169.254）。
- 能读取转换结果（签名下载 URL、文档内容或错误信息）。

## 利用步骤

1. 用 Burp Collaborator/自建 HTTP 服务作为文档 URL，触发连接/转换，确认 collaborator 收到来自 Document Server 的请求（SSRF 成立）。
2. 把 URL 换成内网地址（`http://127.0.0.1:<port>/`、`http://<内网IP>/`）探测服务与端口；观察转换结果/错误差异。
3. 云环境尝试 `http://169.254.169.254/latest/meta-data/` 等元数据路径，读取实例角色凭据（注意不同云厂商路径与需要 Header 的情况）。
4. 把结果保存为文档并通过签名 URL 下载，或从转换错误中提取响应片段。
5. 若 SSRF 只能盲打，结合时间/错误差异做内网端口扫描。

## PoC

原点验证（Burp Collaborator）：

```text
# 让 Document Server 把 collaborator URL 当作文档源
./pwnlyoffice.py -u http://target/ -D http://<collaborator>/ssrf-test shell test
# 观察 collaborator 收到 GET；服务器侧生成包含响应内容的文档
```

文档 URL 可控位置（auth/open 消息关键字段，原文实测结构）：

```json
{"type":"auth","docid":"<id>","openCmd":{"c":"open","id":"<id>","format":"docx",
 "url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}}
```

> 实际字段名/格式随版本不同；核心是“转换器按我们给的 URL 下载”。原文未给出可直接复用的完整 WS 报文。

## 变体与关联

- **文件协议/包装器**：若转换器支持 `file://` 或其它流协议，可读取本地文件（原文未验证，谨慎评估）。
- **解析器侧漏洞**：原文列出文档解析的典型弱点——MS Office XML 的 XXE、解压路径穿越（Zip Slip）、HTML 转 PDF/图片阶段的 SSRF；本卡对应“URL 拉取阶段”的 SSRF，Zip Slip 见 [[web-java-component-onlyoffice-x2t-docx-zipslip-so-hijack-rce]]。
- **其它组件链**：未授权 WebSocket（[[web-java-component-onlyoffice-websocket-unauth-document-download]]）、宏 XSS（[[web-java-component-onlyoffice-macro-eval-xss-nextcloud-admin]]）。
- **通用 SSRF 卡**：`web/generic/ssrf/cloud-metadata.md` 等给出元数据端点与云厂商差异；本卡是 ONLYOFFICE 转换器这一具体入口。

## 检测与防御

- **配置**：升级 7.2；启用 WebSocket JWT 与随机密钥；文档 URL 只允许文档管理器的域名/签名 URL，拒绝内网 IP、`169.254.169.254`、非预期 scheme。
- **网络隔离**：Document Server 出站白名单（只回调文档管理器），禁止访问元数据地址与内网；在云上用 IMDSv2/加固模式并限制跳数；容器网络策略限制横向。
- **检测**：Document Server 进程对非文档管理器域名的 HTTP 请求；对 169.254.169.254 与 RFC1918 地址的连接；转换任务中 URL 字段指向内网；Collaborator 类域名出现在文档源。
- **响应**：发现 SSRF 后检查云凭据是否被读取（CloudTrail/审计日志）、轮换实例角色凭据、隔离 Document Server。
