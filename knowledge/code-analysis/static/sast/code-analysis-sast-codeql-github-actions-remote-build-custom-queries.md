---
id: code-analysis-sast-codeql-github-actions-remote-build-custom-queries
title: 本地 CodeQL 建库失败时借 GitHub Actions 远程建库：加载自定义 qlpack 查询并上传数据库 artifact 供本地复用
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: codeql-github-actions-remote-build-custom-queries
aliases:
- CodeQL 本地编译失败
- GitHub Actions 跑 CodeQL
- codeql-action init queries 加号
- 自定义 qlpack 加载
- upload-artifact CodeQL 数据库
- CodeQL 扫描 Android 项目
tags:
- codeql
- sast
- code-audit
- github-actions
- ci-cd
- qlpack
- artifact
- android
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V739
  verified_at: '2026-11-14T07:43:54+08:00'
  notes: '已对照原文全文与14张截图核对：fork JoyChou93/java-sec-code、Actions 搜 codeql、默认模板提交、运行页、Security→Code scanning 告警、1.ql 内容（@name swallow Cross-site scripting / @id java/xss / security-severity 6.1）、qlpack.yml 与规则同目录、init 的 queries: +./.github/workflows/1.ql、resolve queries 日志含 1.ql 路径、告警列表均一致。未验证点：原文在 upload-artifact 的 codeql.yml 代码块处被截断，卡片中数据库 artifact 路径(${{ runner.temp }}/codeql_databases)为按 runner 实际临时目录补充的合理写法，原文未展示；未实际在 GitHub Actions 复现。'
---

## 一句话结论

当目标项目在本地用 CodeQL CLI 建库失败（典型是 Android/多模块 Java 项目缺 SDK、依赖或编译环境）时，可以把仓库 fork 到自己的 GitHub 账号，用 GitHub 托管的 Actions runner 跑官方 CodeQL 工作流完成建库与扫描；把自定义 `.ql` 规则与 `qlpack.yml` 放进仓库、在 `github/codeql-action/init` 步骤用 `queries: +<路径>` 追加加载，即可在 Security 页看到自定义规则的告警；再加一个 `actions/upload-artifact` 步骤，就能把远程构建好的 CodeQL 数据库下载到本地跑查询。本质是**借用别人的构建环境和算力绕过本地建库瓶颈**，而不是一种新的漏洞技巧。

## 原理

- **CodeQL 建库是瓶颈**：CodeQL 查询运行在由源码编译生成的数据库上，Java/Kotlin/Android 项目需要先成功构建才能完整提取调用图与数据流事实；本地环境装不齐 JDK/Android SDK/依赖，或项目脚本只适配 CI，`codeql database create` 就会失败。
- **GitHub Actions 已内置完整环境**：仓库启用 CodeQL 的默认工作流后，`github/codeql-action/init` 在 GitHub 托管 runner（如 `ubuntu-latest`）上初始化数据库，`autobuild` 自动识别 Maven/Gradle/Android 构建方式并编译，`analyze` 上传结果。runner 镜像预装的语言工具链往往比本地齐全，这正是「本地编译不成功」的替代路径。
- **自定义规则如何被加载**：`init` 步骤的 `queries` 输入支持 `+` 前缀，表示在默认或配置的查询集之外**追加**自定义查询（不加 `+` 则是覆盖）。待加载的 `.ql` 必须与一个 `qlpack.yml` 位于同一目录，声明包名、版本与依赖（如 `codeql/java-all`），否则 `codeql resolve queries` 阶段会报 qlpack 相关错误。原文把官方 XSS 查询复制改名后放在 `.github/workflows/` 下，与 `qlpack.yml`、`codeql.yml` 同目录，init 日志的 `resolve queries ... 1.ql --format=bylanguage --additional-packs ...` 中出现该路径即表示加载成功。
- **告警展示**：`analyze` 步骤把 SARIF 结果上传到 GitHub code scanning，仓库 Security → Code scanning 按规则 `@name`（示例为改名后的 swallow Cross-site scripting）列出告警，可按 tool/rule/severity 过滤；规则里的 `@problem.severity` / `@security-severity` 决定告警级别。
- **数据库落地到本地**：默认工作流只上传 SARIF，不上传数据库本身。在 `analyze` 之前加 `actions/upload-artifact` 步骤，把 runner 上的 CodeQL 数据库目录（如 `${{ runner.temp }}/codeql_databases` 或 `/home/runner/work/_temp/codeql_databases`）打包上传，运行结束后即可从 Actions run 页面下载 zip，本地解压后用 `codeql database analyze` 反复跑任意查询，不必再次建库。
- **与既有「下载他人数据库」路径的区别**：若目标仓库本身已启用 code scanning，可直接用 code-scanning API 下载其预构建数据库（见关联卡）；本卡适用于**没有现成数据库**的项目——通过 fork 后自行触发扫描来生成，并可控制加载哪些自定义规则。
- **限制**：fork 仓库需手动启用 Actions；数据库对应的是触发扫描时的那个 commit，审计结论要绑定 commit；私有代码 fork 到个人账号涉及代码外流合规；Android 等重型项目的 autobuild 仍可能失败，需要在 workflow 里手写编译步骤。

## 触发条件

- 目标项目（尤其 Android/多模块 Java）在本地 `codeql database create` 因编译环境失败，但源码可以在 GitHub Actions runner 上构建。
- 有可用的 GitHub 账号与 fork 权限；公共仓库或自己有权操作的组织仓库。
- 需要运行自定义 CodeQL 查询，或希望把数据库下载到本地反复分析。
- 仓库允许启用 Actions（组织策略未禁用 fork 的 workflow）。

## 利用步骤

1. 在 GitHub 上 fork 目标仓库，进入自己 fork 的仓库 → Actions 标签 → 搜索 `codeql` → 选择 CodeQL Analysis 的 Configure，使用默认配置 `Start commit` 提交 `codeql.yml`。
2. 在仓库内创建自定义规则目录（原文直接放在 `.github/workflows/`）：复制或编写目标 `.ql`（示例为官方 `java/xss` 查询改名），同目录放 `qlpack.yml` 描述包元数据与依赖。
3. 编辑 `codeql.yml` 的 `Initialize CodeQL` 步骤，在 `with` 中追加 `queries: +./.github/workflows/1.ql`（`+` 表示在默认查询集之外追加）；`languages` 建议保留矩阵值，原文注释掉该行也能跑通，但不同 codeql-action 版本对缺省 languages 的行为不一致，保留更稳。
4. 提交后到 Actions 查看运行：`Initialize CodeQL` → `Load language configuration` / `resolve queries` 日志中出现自定义 `.ql` 路径即加载成功；若出现 qlpack 报错，按官方实例补全 `qlpack.yml` 的 name/version/dependencies。
5. 运行结束后到 Security → Code scanning 查看自定义规则产生的告警（规则名取 `.ql` 头部的 `@name`），按规则/严重级别过滤。
6. 若要把数据库拿到本地：在 workflow 的 `analyze` 之前插入 `actions/upload-artifact` 步骤上传数据库目录；运行完成后在 Actions run 页面下载 artifact，本地解压后执行 `codeql database analyze <db> <query.ql> --format=sarif-latest --output=out.sarif`。
7. 对告警逐条回到源码确认可达性与前置条件；自定义查询建议先只跑自有规则，确认命中质量后再叠加官方套件。

## PoC

自定义查询文件 `.github/workflows/1.ql`（示例基于官方 Java XSS 查询，仅改 `@name` 以便在告警列表区分）：

```ql
/**
 * @name swallow Cross-site scripting
 * @description Writing user input directly to a web page
 *              allows for a cross-site scripting vulnerability.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision high
 * @id java/xss
 * @tags security
 *       external/cwe/cwe-079
 */
import java
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.security.XSS
import DataFlow::PathGraph

class XssConfig extends TaintTracking::Configuration {
  XssConfig() { this = "XssConfig" }
  override predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }
  override predicate isSink(DataFlow::Node sink) { sink instanceof XssSink }
  override predicate isSanitizer(DataFlow::Node node) { node instanceof XssSanitizer }
  override predicate isSanitizerOut(DataFlow::Node node) { node instanceof XssSinkBarrier }
  override predicate isAdditionalTaintStep(DataFlow::Node node1, DataFlow::Node node2) {
    any(XssAdditionalTaintStep s).step(node1, node2)
  }
}

from DataFlow::PathNode source, DataFlow::PathNode sink, XssConfig conf
where conf.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "Cross-site scripting vulnerability due to $@.",
  source.getNode(), "user-provided value"
```

同目录 `qlpack.yml`（按官方实例填写，示意）：

```yaml
name: swallow/custom-queries
version: 0.0.1
dependencies:
  codeql/java-all: "*"
```

`codeql.yml` 关键改动（在默认模板基础上）：

```yaml
    - name: Initialize CodeQL
      uses: github/codeql-action/init@v2
      with:
        languages: ${{ matrix.language }}
        # "+" 前缀表示追加自定义查询而非覆盖默认查询集
        queries: +./.github/workflows/1.ql

    # 把数据库带到本地：默认不上传数据库，需显式 upload-artifact
    - name: Upload CodeQL database
      uses: actions/upload-artifact@v3
      with:
        name: codeql-database
        path: ${{ runner.temp }}/codeql_databases
```

原文演示仓库为 `JoyChou93/java-sec-code` 的 fork，运行后 Security → Code scanning 出现 `swallow Cross-site scripting` 告警；具体 action 版本（`init@v2`、`upload-artifact@v3`）随 GitHub 升级可能变化，按当前官方模板替换。

## 变体与关联

- **已有预构建数据库时的捷径**：若仓库已启用 code scanning，直接走 GitHub code-scanning API 下载数据库，见 [[code-analysis-static-codeql-database-download-github-api-local-query]]；本卡适用于没有现成数据库或需要注入自定义 qlpack 的项目。
- **查询写法参考**：自定义污点传播与 source/sink 模型见 [[code-analysis-sast-codeql-custom-taint-steps]]、[[code-analysis-sast-codeql-active-threat-model-source-coverage]]；具体 Java 规则示例见 sast 目录下其它 CodeQL 卡。
- **替代路线**：本地可用 Docker 官方 CodeQL 镜像减少环境差异；Android 项目还可在 workflow 中手写 `gradlew assemble` 等步骤替代 `autobuild`，或用 `semgrep`/`joern` 做轻量替代。
- **边界**：fork 后 Actions 默认可能关闭，需手动启用；组织策略可能禁止 fork workflow；数据库与 commit 绑定，代码更新后需重跑；仓库是否有权扫描、代码外流合规需自行评估。

## 检测与防御

- **作为仓库维护方**：关注 fork 数量与 Actions 使用；公开仓库的代码本就公开，但私有仓库被成员 fork 到外部账号会泄露源码，应通过组织策略限制 fork 与 Actions 权限。
- **代码扫描产物保护**：私有仓库的 code scanning 结果与数据库包含完整代码事实，需限制成员可见范围与 API token scope；关闭不必要的公开 code scanning 或使用自建 runner 并管控产物保留。
- **合规视角**：用 GitHub 托管 runner 扫描第三方代码意味着代码被复制到 GitHub 侧构建，敏感项目应改用自建 runner/本地隔离环境。
- 本卡描述的是既定 CI 功能的使用方式，不涉及绕过，防御重点在代码外流与产物访问控制而非阻断该功能本身。
