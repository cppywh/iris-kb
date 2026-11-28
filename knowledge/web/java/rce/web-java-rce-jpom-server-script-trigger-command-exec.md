---
id: web-java-rce-jpom-server-script-trigger-command-exec
title: Jpom 管理员服务端脚本触发器导致主机命令执行
type: scenario
domain: web
path: web/java/rce
technique: privileged-server-script-trigger-processbuilder-command-execution
aliases:
- Jpom 服务端脚本命令执行
- Jpom script trigger RCE
- Jpom ServerScriptProcessBuilder
- Jpom 触发器命令执行
- CVE-2026-120201 后利用
tags:
- java
- jpom
- rce
- command-execution
- server-script
- processbuilder
- privileged-function
- cve-2026-120201
cve:
- CVE-2026-120201
severity: critical
confidence: medium
status: verified
affected_versions: Jpom v2.11.12
created: '2026-11-28'
updated: '2026-11-28'
verification:
  verified_by: AI独立复核（非文章作者）
  verified_at: '2026-11-28T04:33:33-08:00'
  notes: 复核全文和脚本列表、脚本内容、触发响应、成功日志与只读命令回显截图；明确标注这是已授权管理员功能的命令执行，不是未授权漏洞。未运行PoC。
  unverified:
  - 截图可支持脚本与回显存在，但实际复现环境为文章所述本地靶场；不能泛化为任意部署或权限配置。
---

## 一句话结论

Jpom v2.11.12 的管理员可创建服务端脚本并通过脚本触发器启动服务端进程；若管理员权限被攻陷，该产品能力可在 Jpom 所在主机执行脚本内容并把进程输出写入执行日志。

## 原理

服务端脚本保存接口将脚本内容写入 `ScriptModel`。脚本触发器接口由 `ServerScriptTriggerApiController` 提供，设计为外部系统回调入口，使用脚本对应 token 而非普通登录会话鉴权。触发后，`ServerScriptProcessBuilder` 将脚本写入运行缓存，并按操作系统补充命令解释器，再通过 `ProcessBuilder` 启动进程；标准输出重定向到脚本日志，日志接口可读取执行结果。

这是一个“高权限功能滥用导致命令执行”场景，而不是未授权脚本执行漏洞。前置的认证绕过、弱口令或其他管理员凭据问题需要单独评估。

## 触发条件

- 已获得 Jpom 管理员权限。
- 账户可创建或修改服务端脚本并获取其触发器 token。
- Jpom 服务端进程具有创建临时脚本、启动子进程和写入日志的操作系统权限。
- 需要通过日志接口读取回显时，还要有管理员会话；触发接口本身按文章描述不要求普通登录头，但依赖 token。

文章复现环境为 Jpom v2.11.12 本地授权靶场，使用只读系统信息命令验证；本卡不扩展到任意操作系统、部署或权限配置。

## 利用步骤

1. 在授权靶场中确认管理员账户可使用服务端脚本功能。
2. 创建仅用于安全验证的无副作用脚本，并保存脚本 ID。
3. 为脚本生成触发器 token，记录 token 生命周期和访问控制。
4. 通过触发接口启动脚本，确认返回执行日志标识。
5. 在管理员界面或日志接口读取执行状态和只读输出，核对退出状态与日志落盘。
6. 完成验证后删除测试脚本、触发器和日志，并保留审计记录。

原文含可直接执行的命令与完整请求序列；本卡不复制这些内容，也不执行文章中的 PoC。

## PoC

无可直接运行 PoC（原文提供完整授权靶场流程；本卡仅保留接口职责、进程启动链和安全验证边界）。

## 变体与关联

- 服务端脚本、在线构建、节点脚本、SSH 和 Docker 是不同后利用功能；本文只拆出服务端脚本这一场景。
- 触发接口的免登录设计使 token 泄露或长期保留后可形成持久化风险；持久化和横向影响不在本卡中单独声明为已验证漏洞。
- 与 `web-generic-auth-jpom-condition-expression-admin-session-bypass`、`web-generic-websocket-jpom-userid-condition-auth-bypass` 共享文章中的前置认证风险，但技术机制不同。
- 可关联已有 `web-java-rce` 下的后台脚本/ProcessBuilder 卡片；候选卡为不同产品，不能视为重复。

## 检测与防御

- 将服务端脚本创建、脚本触发器生成、无认证触发、日志读取关联审计；重点关注短时间连续出现的操作。
- 限制服务端脚本功能到必要工作空间和最小权限；关闭不需要的脚本、构建、SSH、Docker 能力。
- 对脚本内容做审核和敏感操作告警，不把脚本触发 token 当作永久凭据；设置过期、撤销、来源白名单和频率限制。
- 限制 Jpom 进程的操作系统权限、子进程能力和网络访问；对 Java 进程派生 shell/cmd 子进程做 EDR 监测。
- 升级 Jpom 到文章所述修复版本或更高版本，并审计已有脚本、触发器和日志，轮换管理员及相关资产凭据。
