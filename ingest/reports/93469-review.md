# 93469 蒸馏与核对报告（等待人工复核）

## 来源与读取范围

- 文章 ID：93469
- 文章标题：CVE-2026-120201 Jpom 认证绕过与命令执行漏洞全链路分析
- 本次仅处理该单篇文章，未调用批量 crawl/sync。
- 正文：已完整读取本地暂存文本，包含摘要、正文一至十二节、附录 A-C。
- 图片：爬虫下载 16 张 PNG。已读取截图中可识别的代码、认证响应、脚本执行和修复 diff；部分截图文字较小无法逐字确认，不把它们作为独立事实依据。相关卡片保持 `confidence: medium`，并记录未核实边界。
- 安全边界：未运行文章中的 PoC、命令、脚本或附件。

## 场景决策

### 纳入 1：认证头条件表达式导致管理员会话绕过

- Draft：`ingest/staging/93469/web-generic-auth-jpom-condition-expression-admin-session-bypass.md`
- 路径：`web/generic/auth`
- 选路：现有 taxonomy 的“认证与会话”是最具体匹配；不新建目录。
- 文章证据：兼容认证头 → `UserService.checkUser` → `queryByBean` → Hutool `Condition`；条件查询返回用户并写入 Session。文章环境明确为 Jpom v2.11.12，并给出修复版本 v2.11.13。
- 去重：`recommendation: new`；top 候选均为不同产品或不同机制，未发现同一场景。

### 纳入 2：WebSocket 握手 userId 入口

- Draft：`ingest/staging/93469/web-generic-websocket-jpom-userid-condition-auth-bypass.md`
- 路径：`web/generic/websocket`
- 选路：现有 taxonomy 的 WebSocket 节点；这是同一根因的不同入口，按一张卡一个场景单独记录，并与纳入 1 互链。
- 文章证据：`ServerWebSocketInterceptor.beforeHandshake` 从查询参数取得 userId 并调用相同 `checkUser`；文章给出靶场对比结果，证明用户校验阶段已通过后才在后续 handler 类型判断失败。
- 去重：`recommendation: new`；top 候选为 WebSocket 隧道、C2、CSWSH 或其他产品，未发现同一场景。

### 纳入 3：管理员服务端脚本触发器命令执行

- Draft：`ingest/staging/93469/web-java-rce-jpom-server-script-trigger-command-exec.md`
- 路径：`web/java/rce`
- 选路：现有 taxonomy 的 Java 命令执行节点；不新建目录。
- 文章证据：管理员创建脚本；触发器接口使用 token；`ServerScriptProcessBuilder` 通过 ProcessBuilder 启动脚本并将输出写入日志。文章在本地授权靶场以只读命令验证回显。
- 边界：这是高权限功能滥用后的后利用场景，不把它误写成独立的未授权脚本执行漏洞。
- 去重：`recommendation: new`；top 候选为其他 Java 脚本/表达式/ProcessBuilder 场景，产品和机制不同，未发现同一场景。

## 排除项

- 未另建“多种 payload”卡：属于同一认证场景的输入变体，已合并到纳入 1 的原理/边界说明。
- 未另建“WebSocket + 命令执行”卡：文章只证明 WebSocket 入口的认证阶段，命令执行需要后续功能条件，已拆为纳入 2 与纳入 3。
- 未另建“触发器持久化/横向移动”卡：文章描述了长期 token、账号、SSH/Git/Docker 等影响，但本次未将其作为独立、完整且单一的可复用场景；相关影响保留在卡片的变体与检测防御中。
- 未纳入 DoS、崩溃、OOM、资源耗尽场景；原文未提供此类需入库场景。
- 未将文章中的版本、CVSS、作者、来源 URL 写入任何卡片 frontmatter；来源仅保留在本报告。

## 工具结果

- 三张 draft 均完成 `kb dedup --draft ... --json`；报告分别为：
  - `93469-web-generic-auth-jpom-condition-expression-admin-session-bypass-dedup.json`
  - `93469-web-generic-websocket-jpom-userid-condition-auth-bypass-dedup.json`
  - `93469-web-java-rce-jpom-server-script-trigger-command-exec-dedup.json`
- 三张 draft 的 recommendation 均为 `new`；未发现 duplicate/likely_duplicate top 候选。
- `kb dup-scan --json`：staging 3 张卡，0 对候选重复。
- `kb path-check`：三条路径均 `exists`，对应现有 taxonomy 节点。
- draft 固定七段结构齐全，无 source/sources/source_url/作者/文章 ID/URL 字段。
- 严格 `kb validate --strict-paths --json` 对本批无新增路径错误；全库仍有两张既有 LaTeX 卡使用 taxonomy 未定义的 `web/generic/latex`。首次全库校验报告了 README AUTO-INDEX stale，入库后运行 `kb index` 已重建索引。
- 批内复扫将 HTTP 认证头卡与 WebSocket 握手卡判为 `related`，不是重复：同根因的两个独立入口，已互链并分别描述边界。

## 当前状态

- 三张卡均已加入个人知识库并记录独立复核状态 `verified`，confidence 保持 medium；没有运行文章 PoC。
- 入库后的全库索引共 8,227 张卡，索引构建无解析错误。
- `kb commit` 未能运行：个人仓库里的 CLI 调用到上游 `crawler` 模块时缺少该模块。因此文章 processed ledger 未更新，原始临时抓取材料仍留在 `ingest/tmp/93469/`，未删除。
- Git 提交尚未完成；相关卡片、索引和审核报告已单独暂存，其他既有工作区改动未纳入暂存。
