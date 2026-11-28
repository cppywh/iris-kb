---
id: web-java-framework-struts2-ognl-waf-bypass-dollar-brace-plus-concat
title: Struts2 S2-016/S2-045 OGNL 漏洞绕 WAF：$ 与 % 互换、双写大括号、+ 拼接 OGNL 关键词
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-ognl-waf-bypass-dollar-brace-concat
aliases:
- Struts2 绕 WAF
- S2-016 绕 WAF
- S2-045 绕 WAF
- 双写大括号
- '% 与 $ 互换'
- OGNL 关键字拆分
tags:
- java
- struts2
- ognl
- waf-bypass
- s2-016
- s2-045
- rce
cve:
- CVE-2013-2251
- CVE-2017-5638
severity: high
confidence: high
status: draft
created: '2026-11-16'
updated: '2026-11-16'
---

## 一句话结论

当 Struts2 的 S2-016（`redirect:`/`redirectAction:` OGNL 求值）或 S2-045（Content-Type 头 OGNL）被 WAF 关键字规则拦截时，可利用 Struts2 自身的语法特性绕行：`%{...}` 与 `${...}` 在 OGNL 上下文可互换（WAF 拦 `%` 就换 `$`）、双写大括号改变字面特征（如把 `%{...}` 写成 `%{{...}}` 一类变体）让规则匹配不到、把 OGNL 关键字用 `+` 字符串拼接拆开（如 `#contex`+`t[...]`）使请求中不出现连续关键字；原文在 WAF 环境下用这些手法使 S2-016 回显 `11*11=121`、S2-045 回显 `111*111=12321`。

## 原理

- **Struts2 的 OGNL 语法弹性**：Struts2 标签/请求解析中 `%{}` 与 `${}` 都能进入 OGNL 求值路径；S2-016 的 `redirect:` 前缀后内容按 OGNL 处理，S2-045 的 Content-Type 头内容被 OGNL 解析。WAF 通常只黑名单 `%{` 或 `${` 其中之一，换另一种写法即可通过。
- **双写大括号**：WAF 规则按正则匹配 `%{` 等连续特征；在表达式外层多写一对大括号（形如 `%{{...}}`、原表达式仍在内部）后，字符串不再匹配简单规则，而 Struts2 的解析仍能取到并求值内部表达式（原文 S2-016 `redirect:` 载荷用此法从被拦到执行 `11*11` 回显 121）。
- **`+` 拆分关键词**：S2-045 载荷很长且含 `#context`、`com.opensymphony.xwork2.dispatcher.HttpServletResponse` 等固定关键字；把这些关键字拆成两段并用 OGNL 字符串拼接 `+` 连接（如 `#contex`+`t[...]`），请求报文里不出现连续 `#context`，WAF 关键字检测失效，而 OGNL 求值时先拼接再解析，语义不变。
- **为什么成立**：WAF 做的是词法/正则匹配，Struts2 做的是语法解析，两者对同一字节串的理解不一致——这是典型的解析差异绕过，与 SQL 注释/编码绕过同理。
- **工具依赖**：公开扫描/利用工具（原文用 Struts2 全版本检测工具）载荷固定，容易被 WAF 直接拦；手工改写载荷是绕过关键。

## 触发条件

- 目标为 Struts2 且存在 S2-016（2.0.0–2.3.15，`redirect:`/`redirectAction:` 前缀求值）或 S2-045（CVE-2017-5638，受影响版本 Content-Type OGNL）。
- 前置 WAF 以关键字/正则黑名单方式拦截公开 POC，但未做 OGNL 语法级解析或请求规范化。
- 后端未被上游代理做与 WAF 一致的严格校验（畸形/变体语法能到 Struts2 解析层）。

## 利用步骤

1. 指纹识别：看 `.action`/`.do` 后缀、`!method` 形式、`?actionErrors=1111111` 回显异常，以及 devMode 下 `/struts/webconsole.html` OGNL 控制台是否存在。
2. 先发公开 PoC 确认 WAF 拦截（如 S2-016 `redirect:${('11'*11)}` 无响应/被重置）。
3. S2-016：换 `$`/`%` 写法并对大括号做双写变形，发送后观察 `Location` 中是否出现 `121`。
4. S2-045：把 Content-Type 中的 OGNL 关键字用 `+` 拆分拼接，构造 `%{(#contex`+`t['com.opensymphony.xwork2.dispatcher.HttpServletResponse']...)}` 形式，观察响应头是否出现计算结果（如 `vulhub: 12321`）。
5. 成功后把表达式换成命令执行/回显链，再按需落地内存马或执行系统命令。

## PoC

```http
POST /memoshow.action HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

redirect:${('11'*11)}
```

```http
POST /memoshow.action HTTP/1.1
Host: target
Content-Type: %{(#contex+t['com.opensymphony.xwork2.dispatcher.HttpServletResponse']).addHeader('vulhub','111'*'111')}
Content-Length: 0
```

说明：原文以 Burp 截图验证 S2-016 返回 `Location: /121`、S2-045 响应头 `vulhub: 12321`；双写大括号的具体变形以目标 WAF 规则为准，需按实况微调，PoC 未在本机复跑。

## 变体与关联

- S2-016 漏洞本身见 [[web-java-framework-struts2-s2-016-legacy-version-ognl-rce]]；S2-045 属 Content-Type OGNL RCE（CVE-2017-5638）。
- 通用请求体编码型 WAF 绕过见 [[web-generic-http-smuggling-content-encoding-request-body-waf-bypass]]；字符串拼接规避静态关键字检测的同类思路见 [[web-php-rce-webshell-string-not-dynamic-call-av-bypass]] 等。
- 变体：Unicode/HEX 编码 Java 关键字后由 JVM 自动解码，也可绕过部分 WAF 的明文规则。

## 检测与防御

- 修复：升级 Struts2 到修复版本（S2-016 升 2.3.15.1+，S2-045 升 2.3.32/2.5.10.1+）；关闭 devMode 与 OGNL 控制台。
- WAF：对 Struts2 请求做规范化/解码后再检测，覆盖 `$`/`%` 两种前缀、大括号变体与 `+` 拼接后的语义；监控 Content-Type、redirect 参数中的 OGNL 特征。
- 检测：`Location` 头或响应头出现算术表达式结果、异常 OGNL 关键字片段、同一来源对 `.action` 的变异请求。
