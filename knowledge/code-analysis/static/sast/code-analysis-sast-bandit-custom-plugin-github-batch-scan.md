---
id: code-analysis-sast-bandit-custom-plugin-github-batch-scan
title: Bandit 开源项目批量漏洞狩猎：GitHub Search API 枚举 Python 项目 + 自定义插件与 imports/calls 黑名单扫描生成 HTML 报告
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: bandit-custom-plugin-github-batch-vuln-hunting
aliases:
- Bandit 自定义插件
- B201 flask_debug_true
- calls.py imports.py 黑名单
- GitHub API 批量克隆扫描
- Python 开源项目漏洞挖掘
- bandit -r 批量审计
tags:
- sast
- bandit
- python
- github-api
- custom-plugin
- blacklist
- batch-scan
- vulnerability-hunting
- code-audit
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V825
  verified_at: '2026-11-15T17:42:13+08:00'
  notes: 已对照原文 content.md 与全部12图核对：img01 pip 安装 bandit 1.7.1（仅工具版本，非受影响组件）；img02 bandit -r 对 Flask 项目报 B105/B608/B310；img03 插件清单 B101-B325...；img04 上下文助手函数表；img05 B403 imports 黑名单（pickle/cPickle/dill/shelve）；img06 B303 hashlib.md5 calls 匹配；img07 plugin+blacklist 拼接；img08 args.targets/recursive/excluded_paths；img09 generic_visit AST 遍历；img10 搜索 cms language:python 6150 仓库；img11 API html_url；img12 scan HTML 报告（B105 命中）。卡片自定义插件 B201 代码、imports/calls 编号范围、未认证限速 10/min、每页 sleep 62s、批量脚本与原文一致。原文无受影响软件版本，affected_versions 留空正确。dedup 仅与自身 duplicate，CodeQL/LLM 审计关联卡为不同工具链，成立。未验证点：未运行原文脚本。
---

## 一句话结论

用 GitHub Search API 按业务关键词 + `language:python` 批量枚举开源项目（原文搜索 `cms+language:python` 得到 6000+ 仓库），`git clone` 后逐项目执行 `bandit -r` 生成 HTML 报告，再配合自定义插件（如 B201 检测 Flask `debug=True`）与 `imports.py`/`calls.py` 黑名单（B403 pickle 导入、B303 hashlib.md5 调用等），可以把成规模的 Python 项目快速筛成「可疑漏洞清单」，用于开源项目漏洞挖掘或目标筛选。

## 原理

- **Bandit 的工作方式**：把 Python 源文件解析成 AST，对节点运行插件（`bandit/plugins`）与黑名单规则（`bandit/blacklists`），按 severity/confidence 输出报告。内置规则覆盖 assert/exec（B101/B102）、硬编码密码/临时目录（B105-B108）、Flask debug（B201）、pickle/marshal/md5（B301-B303）、XML 解析、urllib、telnetlib 等常见危险模式，编号 B101-B703。
- **自定义插件可编码目标特有模式**：用 `@test.test_id("B201")` + `@test.checks("Call")` 装饰器声明测试点，在函数体内用上下文助手（`is_module_imported_like("flask")`、`call_function_name_qual`、`check_call_arg_value("debug","True")`、`get_lineno_for_call_arg`）判断 AST 节点是否命中。原文的 B201 即检测「导入了 flask 且调用 `*.run(debug=True)`」——该配置会暴露 Werkzeug 调试器导致任意代码执行。
- **黑名单规则的匹配语义**：`imports.py` 定义 B401-B415（危险 import，如 B403 的 `pickle/cPickle/dill/shelve`，对应反序列化风险）；`calls.py` 定义 B301-B325（危险调用），要求「包已导入」+「调用限定名逐段匹配」同时成立，例如 `import hashlib` + `hashlib.md5()` 命中 B303，而 `hashlib.md2()` 不命中。
- **批量化的可行性**：GitHub Search API 的 `q`、`per_page`、`page` 参数支持按语言/关键词分页；未认证请求限速 10 次/分钟，而每页项目的 clone+扫描通常超过 60 秒，原文因此每页扫描完 sleep 到 62 秒再请求下一页，天然适配限速。
- **局限**：Bandit 是 AST 模式匹配而非污点追踪，只报「可疑模式」不证明可利用（如硬编码 password 可能误报），批量结果必须人工复核；这也是它能高速处理大量项目的原因。

## 触发条件

- 授权范围内的漏洞研究/开源项目审计（只扫描公开代码，不针对未授权系统）。
- 目标生态以 Python 为主（CMS、Web 框架、工具类项目）。
- 本地有足够磁盘与时间做 clone 与扫描；能访问 GitHub API（未认证即可，受限速约束）。

## 利用步骤

1. 用 GitHub Search API 按关键词收集仓库：`https://api.github.com/search/repositories?q=cms+language:python&per_page=10&page=1`，取每个 item 的 `html_url`。
2. 逐仓库 `git clone` 到本地。
3. 对每个仓库执行 `bandit -r ./<repo> -f html -o ./<repo>/scan_<repo>.html`，生成 HTML 报告。
4. 按需扩展检测能力：为目标生态编写自定义插件（框架特有危险配置、内部 API 误用），或向 `calls.py`/`imports.py` 增加危险导入/调用对。
5. 按页循环并在每页扫描结束后等待约 62 秒，规避未认证 API 限速（每秒/每分钟请求上限）。
6. 人工复核报告：优先看 High/Medium severity 且 Confidence 高的项（SQL 拼接 B608、`urllib.urlopen` 任意协议 B310、pickle 导入 B403、Flask debug B201 等），再回到源码确认数据流与可达性。

## PoC

原文的批量脚本（GitHub API + git clone + bandit，注意限速）：

```python
import time, requests, json, os, datetime, logging
MAX_NUM = 2
def getRepItem(keyword, per_page=10):
    for i in range(1, MAX_NUM):
        starttime = datetime.datetime.now()
        url = "https://api.github.com/search/repositories?q={}&per_page={}&page={}".format(keyword, per_page, i)
        rep = requests.get(url, timeout=5)
        items = json.loads(rep.text)['items']
        for j in range(len(items)):
            rep_url = items[j]['html_url']
            cloneRsp(rep_url)
            filename = rep_url.split('/')[4]
            callBandit(filename)
        endtime = datetime.datetime.now()
        checkTime((endtime - starttime).seconds)
def cloneRsp(url):
    os.system('git clone {}'.format(url))
def callBandit(filename):
    os.system("bandit -r ./{} -f html -o ./{}/scan_{}.html".format(filename, filename, filename))
def checkTime(runtime):
    if runtime < 60:
        time.sleep(62 - int(runtime))
```

自定义插件骨架（原文 B201 思路）：

```python
import bandit
from bandit.core import issue
from bandit.core import test_properties as test

@test.test_id("B201")
@test.checks("Call")
def flask_debug_true(context):
    if context.is_module_imported_like("flask"):
        if context.call_function_name_qual.endswith(".run"):
            if context.check_call_arg_value("debug", "True"):
                return bandit.Issue(
                    severity=bandit.HIGH, confidence=bandit.MEDIUM,
                    cwe=issue.Cwe.CODE_INJECTION,
                    text="Flask app run with debug=True exposes Werkzeug debugger.",
                    lineno=context.get_lineno_for_call_arg("debug"))
```

## 变体与关联

- 深度分析可换用 CodeQL（[[code-analysis-static-codeql-database-download-github-api-local-query]]）或 LLM 审计流水线（[[code-analysis-vuln-discovery-llm-sast-vulnhuntr-python-audit-pipeline]]）；Bandit 更适合大范围初筛。
- 黑名单思路可迁移到其他语言/工具（Semgrep 规则、自定义 AST 脚本）；对 Web 源码审计，Bandit 可直接跑在下载的 vendor/备份源码上做初筛。
- 与人工审计的衔接：Bandit 的 B608（SQL 拼接）、B403（pickle 导入）、B201（debug）等命中项是后续污点分析/动态验证的高价值起点。

## 检测与防御

- 该流程全部在攻击者本地对公开代码进行，目标侧没有流量特征，无法从网络层检测。
- 防御侧应主动用同类工具（Bandit 及其插件、CodeQL/Semgrep）在 CI 中扫描自身代码，优先修复 B608/B403/B201 等可达高危模式；发布前移除调试配置与硬编码凭据。
- 对开源项目维护者：公开仓库中的危险模式会被批量工具首先命中，需在 README/发布说明中明确安全配置，避免把示例代码误用为生产配置。
