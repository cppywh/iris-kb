# LaTeX 注入

## 这层是什么

pdflatex/mpost 文档编译注入：任意文件读取、write18 命令执行与特殊字符绕过。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [LaTeX 注入任意文件读取：\input/\openin+\read 读系统文件，catcode 绕过 #/_/$/& 特殊字符与 verbatiminput 变体](web-generic-latex-input-read-arbitrary-file-read.md) | verified | high | 2026-11-15 |
| [pdfLaTeX 命令执行：\write18 与 shell_escape_commands 白名单二进制、mpost -tex 参数注入 bash](web-generic-latex-write18-shell-escape-mpost-rce.md) | verified | high | 2026-11-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
