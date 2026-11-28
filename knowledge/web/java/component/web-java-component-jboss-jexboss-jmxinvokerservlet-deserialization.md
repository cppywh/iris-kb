---
id: web-java-component-jboss-jexboss-jmxinvokerservlet-deserialization
title: JBoss 6.x jmx-console/JMXInvokerServlet 未授权反序列化：jexboss 一键探测并拿到 Administrator 权限 shell
type: scenario
domain: web
path: web/java/component
technique: jboss-jexboss-jmxinvokerservlet-deserialization
aliases:
- jexboss
- JBoss 反序列化
- JMXInvokerServlet 反序列化
- jmx-console 未授权
- CVE-2015-7501
- JBoss 6.1.0 反序列化
tags:
- jboss
- java
- deserialization
- jexboss
- jmxinvokerservlet
- jmx-console
- rce
cve:
- CVE-2015-7501
severity: critical
confidence: high
affected_versions: JBoss AS 6.1.0.Final（原文环境）
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V772
  verified_at: '2026-11-14T17:27:01+08:00'
  notes: 已对照 content.md 全文与 37 张图核对：图01 jexboss 1.2.4 输出 jmx-console VULNERABLE、JMXInvokerServlet VULNERABLE、admin-console EXPOSED（web-console/应用反序列化/servlet 反序列化/Jenkins 均 OK，Struts2 检查时连接被断），与卡内 PoC/流程一致；图02 whoami=win-vg2abknmr7g\administrator；图04/05 tasklist /svc 进程列表经 ddosi.org 在线杀软查询无匹配（已修正卡内表述）；图09 certutil 下载 111.exe；fscan 识别 [Jboss]。affected_versions 保留 JBoss AS 6.1.0.Final（原文环境）标注，原文未给受影响区间故不扩张。cve CVE-2015-7501 为 JMXInvokerServlet 反序列化的正确对应。dedup：唯一 exact 为自身，最高非自身候选为 /invoker/readonly CVE-2017-12149 卡（端点/入口不同，related），dup-scan 无涉及本篇 pair。未验证点：未复跑 jexboss 实测。
---

## 一句话结论

对外暴露的 JBoss AS 6.1.0.Final 若 `/invoker/JMXInvokerServlet`（及 `/jmx-console`）可未授权访问，jexboss 会探测出这些端点并利用 JMXInvokerServlet 的 Java 反序列化（CommonsCollections 等 gadget）直接执行系统命令；原文用 `python jexboss.py -u http://target/` 即获得 `win-vg2abknmr7g\administrator` 权限的 shell。

## 原理

- **JMXInvokerServlet** 是 JBoss 的远程 JMX 调用端点，接受 Java 序列化对象且默认不做身份认证；攻击者把 ysoserial 等工具生成的 gadget 链作为请求体提交，JBoss 进程反序列化时触发 `readObject` 链执行任意代码（CVE-2015-7501 系）。
- **jmx-console** 是 JBoss 的 JMX 管理 Web 控制台，默认允许未授权访问（或弱口令），可被用来部署 MBean/WAR；jexboss 在探测阶段把它与 web-console、admin-console 一起检查。
- **jexboss 的流程**：先逐项探测 `jmx-console`、`web-console`、`JMXInvokerServlet`、`admin-console`、应用反序列化、Jenkins、Struts2 等；命中后再选择对应的 JBoss 反序列化 payload 投递，成功后提供交互式命令执行。原文输出显示 `jmx-console: VULNERABLE`、`JMXInvokerServlet: VULNERABLE`、`admin-console: EXPOSED`。
- **权限**：命令在 JBoss 进程上下文中执行；原文服务以管理员账户运行，`whoami` 直接是 `win-vg2abknmr7g\administrator`（Windows 环境），后续可下载 C2/工具做内网渗透。
- 与 `/invoker/readonly` 的 CVE-2017-12149 属同类不同端点：两者都是 HttpInvoker 系列反序列化，只是路径与受影响版本不同；JMXInvokerServlet 是 JBoss AS 4.x/5.x/6.x 的经典入口。

## 触发条件

- JBoss AS（原文 6.1.0.Final）对外暴露，`/invoker/JMXInvokerServlet`、`/jmx-console` 可达且无需认证。
- 目标 classpath 存在可利用的反序列化 gadget（JBoss 自带 CommonsCollections 等库）。
- 攻击者能向端点 POST 序列化数据（jexboss 可自动完成探测与投递）。

## 利用步骤

1. 访问目标根路径确认 JBoss 版本/欢迎页（原文 fscan 也识别出 `[Jboss]`）。
2. 运行 jexboss：`python jexboss.py -u http://target/`，观察探测结果。
3. 命中 `JMXInvokerServlet VULNERABLE` 后按其提示进入交互 shell，执行 `whoami` 验证权限。
4. 获取权限后按需下载后续工具（原文用 certutil 下载 CS payload），进行主机信息收集与内网横向。
5. 若 jexboss 默认利用失败，可手工用 ysoserial 生成 CommonsCollections gadget，POST 到 `/invoker/JMXInvokerServlet`。

## PoC

```bash
python jexboss.py -u http://target/
# [*] Checking jmx-console: [ VULNERABLE ]
# [*] Checking JMXInvokerServlet: [ VULNERABLE ]
# [*] Checking admin-console: [ EXPOSED ]
```

进入 jexboss shell 后：

```text
Shell> whoami
win-vg2abknmr7g\administrator
```

原文实测：jexboss 成功拿到管理员 shell，把 `tasklist /svc` 的进程列表提交在线杀软查询服务比对后无匹配（判定未装杀软），随后下载 C2 上线并做内网扫描。

## 变体与关联

- 变体：JBoss AS 5.x/6.x 的 `/invoker/readonly` CVE-2017-12149，见 [[web-java-component-jboss-cve-2017-12149-invoker-readonly-deserialization]]；JBoss 4.2.3 的 4446 端口反序列化见 [[web-java-component-jboss-4-2-3-4446-deserialization]]。
- 变体：jexboss 同时覆盖 Jenkins、Struts2 等 Java 生态漏洞，可用于大范围资产筛查；也可用 ysoserial、ysoserial.net（Windows 侧）替代。
- 关联：Java 反序列化 gadget 的通用原理可参考 web/java/deserialization 目录下相关卡。

## 检测与防御

- 防御：升级/迁移 JBoss AS，删除或限制 `/invoker/*`、`/jmx-console`、`/web-console`、`/admin-console` 的访问（仅内网/管理网 + 认证）。
- 防御：JMX 管理接口启用强认证与 TLS；禁止 JBoss 进程以管理员/域账户运行，降权运行并限制出网。
- 检测：访问日志中出现 `/invoker/JMXInvokerServlet`、`/jmx-console` 探测；POST 请求体为 Java 序列化魔数 `AC ED 00 05`；jexboss 的 User-Agent/探测路径特征；JBoss 进程异常启动 cmd/powershell。
- 检测：主机侧监控 JBoss Java 进程创建子进程、下载工具与出站连接。
