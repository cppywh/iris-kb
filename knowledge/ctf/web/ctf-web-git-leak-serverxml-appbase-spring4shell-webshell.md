---
id: ctf-web-git-leak-serverxml-appbase-spring4shell-webshell
title: Spring4Shell 前先用 .git 泄露的 server.xml 定位 appBase：按 chaitin/ROOT 指定 --dir 写 JSP Webshell
type: scenario
domain: ctf
path: ctf/web
technique: git-leak-appbase-spring4shell-webshell
aliases:
- Spring4Shell appBase
- .git 泄露 server.xml
- spring4shell --dir
- chaitin/ROOT
- AccessLogValve 目录定位
- git_extract.py
tags:
- ctf
- web
- spring4shell
- cve-2022-22965
- git-leak
- appbase
- tomcat
- webshell
- exploit-chain
cve:
- CVE-2022-22965
severity: critical
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V772
  verified_at: '2026-11-14T17:38:53+08:00'
  notes: 已对照 content.md 全文与 5 张图核对：原文第85-113行为 Spring4Shell 关卡——.git 泄露后用 git_extract.py 恢复，cat server.xml | grep appBase 得 appBase="chaitin"（原文 Host name 打码为 XXXX），随后 python3 exploit.py --url http://47.98.216.107:31584/ --dir chaitin/ROOT，webshell 写入 /tmp/shellcode.jsp 并访问 ?cmd=id 读 flag；卡内步骤与命令一致，已将 PoC 注释中的 <Host name="localhost"> 改回原文的 XXXX 打码。修正：原文未标注 Spring/Tomcat 任何版本（只写“根据CVE-2022-22965进行EXP利用”），卡片原 affected_versions 声称“原文引用…受影响范围”不实，已按规则 --clear（版本区间信息以既有 verified 卡 web-java-framework-spring-cve-2022-22965-accesslogvalve-webshell 为准，本卡不重复声明）。dedup_review 成立：既有 Spring4Shell 卡讲 class.module.classLoader 数据绑定与 AccessLogValve 原理、默认 webapps/ROOT；本卡独有贡献是 .git 泄露 server.xml 定位非默认 appBase（chaitin/ROOT）再定 --dir，属不同场景链，保留并列；另与 pentest-recon-git-directory-exposure-source-recovery 为原语级 related 合理。dup-scan.json 无涉及本篇 pair。未验证点：未复跑 git_extract 与 exploit.py。
---

## 一句话结论

目标存在 `.git` 泄露时，可先恢复源码里的 `server.xml`，从 `<Host ... appBase="chaitin">` 得知实际 Web 根目录，再运行 Spring4Shell EXP 时把 `--dir` 指定为 `chaitin/ROOT`（而不是默认的 `webapps/ROOT`）；这样 AccessLogValve 改写的日志才会落到可访问的 Web 目录，写入的 `/tmp/shellcode.jsp` 才能被访问并执行命令。

## 原理

- **Spring4Shell 的写入路径依赖部署目录**：CVE-2022-22965 通过 `class.module.classLoader...pipeline.first.*` 改写 Tomcat `AccessLogValve` 的 `directory/prefix/suffix/pattern`，日志文件写到 `directory` 指定的目录。`directory` 必须是目标实际 Web 应用可访问的目录（通常是 `<appBase>/ROOT`），否则 webshell 写到不存在或不可访问的位置。
- **appBase 不一定是默认值**：Tomcat `server.xml` 的 `<Host name="..." appBase="...">` 决定应用部署根目录；本项目 `appBase="chaitin"`，因此正确目录是 `chaitin/ROOT`，与默认 `webapps/ROOT` 不同。
- **.git 泄露提供配置**：`.git` 目录暴露时，用 GitTools/git_extract 等恢复仓库工作区，即可读到 `server.xml`（或其他部署配置），确定 appBase 与应用上下文；这是打 Spring4Shell 前确定 `--dir` 的关键信息。
- **EXP 需要手工指定 dir**：公开 EXP（如 reznok/Spring4Shell-POC）默认目录往往写死或需手工传入；原文用 `python3 exploit.py --url http://target/ --dir chaitin/ROOT` 指定 Web 路径，webshell 被写到 `/tmp/shellcode.jsp`，访问该路径执行命令。
- 本质是“漏洞利用参数依赖目标部署信息”，而源码/配置泄露正好补上这块拼图；没有 appBase 信息时盲目用默认路径常导致写入失败或 404。

## 触发条件

- 目标站点存在 `.git` 目录暴露，可恢复 `server.xml`/部署配置。
- Spring Framework/Tomcat 处于 CVE-2022-22965 受影响范围，AccessLogValve 启用且目录可写。
- 攻击者能访问参数绑定接口并发送 `class.module.classLoader...` 参数。
- 恢复出的 appBase 对应当前运行实例（配置与线上一致）。

## 利用步骤

1. 探测 `/.git/HEAD`、`/.git/config` 等，用 `git_extract.py http://target/.git/` 或 GitTools 恢复源码。
2. 在恢复目录中定位 `server.xml`：`cat <host>_<port>/server.xml | grep appBase`，得到如 `appBase="chaitin"`。
3. 确认应用上下文（通常为 ROOT），得到 EXP 的 `--dir` 值 `chaitin/ROOT`。
4. 运行 Spring4Shell EXP：`python3 exploit.py --url http://target/ --dir chaitin/ROOT`。
5. 访问写入的 webshell（原文 `/tmp/shellcode.jsp?cmd=id`）验证命令执行，再读取 flag。
6. 若失败，回查 appBase 是否与运行实例一致、AccessLogValve 是否启用、Tomcat 版本与目录权限。

## PoC

```bash
python3 git_extract.py http://47.98.216.107:31584/.git/
cat 47.98.216.107_31584/server.xml | grep appBase
# <Host name="XXXX" appBase="chaitin" ...>（原文 Host name 已打码为 XXXX）

python3 exploit.py --url http://47.98.216.107:31584/ --dir chaitin/ROOT
curl "http://47.98.216.107:31584/tmp/shellcode.jsp?cmd=id"
```

原文实测：按 `chaitin/ROOT` 指定目录后 webshell 写入成功，访问 `/tmp/shellcode.jsp` 执行命令并读取 flag。

## 变体与关联

- 关联：Spring4Shell 原理与 AccessLogValve 属性链见 [[web-java-framework-spring-cve-2022-22965-accesslogvalve-webshell]]。
- 关联：.git 目录恢复方法见 [[pentest-recon-git-directory-exposure-source-recovery]]。
- 变体：appBase 信息也可来自其它泄露（备份文件、Tomcat 报错、目录扫描、Actuator/env、Docker 配置）；没有泄露时可通过默认 `webapps/ROOT`、报错路径、日志路径猜目录。
- 变体：Spring4Shell 的目录也可指向其他可访问子目录；写入后路径由 `prefix`/`suffix`/`fileDateFormat` 共同决定。

## 检测与防御

- 防御：修复 .git 暴露（Web 服务器拒绝 `/.git`、部署时删除版本库）；升级 Spring/Tomcat 修复 CVE-2022-22965。
- 防御：Tomcat 配置禁止/限制 AccessLogValve 的属性被运行时改写；对 Web 目录设置不可执行/最小写权限。
- 检测：访问 `/.git/HEAD`、批量对象拉取；Spring4Shell 特征参数 `class.module.classLoader.resources.context.parent.pipeline.first.*`；Web 目录出现异常 JSP（尤其 `/tmp/*.jsp`）。
- 检测：Tomcat 日志/文件系统监控 access log 配置变更与新 JSP 文件生成。
