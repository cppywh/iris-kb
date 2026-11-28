---
id: web-java-component-tomcat-coyoteadapter-semicolon-normalize-parser-differential
title: Tomcat CoyoteAdapter URL 解析差异：parsePathParameters 丢弃 ;参数 + normalize 归一化 ../，绕过后缀白名单与 getRequestURI 鉴权
type: scenario
domain: web
path: web/java/component/tomcat
technique: tomcat-coyoteadapter-semicolon-normalize-parser-differential
aliases:
- Tomcat URL 解析特性
- parsePathParameters
- normalize 归一化
- 分号路径参数绕过
- /;/admin 绕过
- /aaa/../admin
- Tomcat 后缀白名单绕过
- getRequestURI 与路由不一致
tags:
- tomcat
- url-parsing
- parser-differential
- semicolon
- path-normalization
- waf-bypass
- auth-bypass
- java
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V848
  verified_at: '2026-11-16T06:47:32+08:00'
  notes: 已对照原文与全部19图核对：图10 Connector/ProtocolHandler/Adapter 架构、图11 CoyoteAdapter.service 中 parsePathParameters→URI 解码→normalize 顺序、图12-14 parsePathParameters 对 /123;456/../index.jsp 的 semicolon=4/pv=456 覆盖前移、图15-19 normalize 四类处理（\→/、//→/、/./ 去点、/../ 覆盖回溯至 /index.jsp end=10）均与卡一致；原文主页可达变体集 11 条与 PoC 完全对应，Shiro <1.5.2/<1.5.3/<1.6.0 CVE-2020-1957/11989/13933 引用版本一致（仅案例上下文，未填 affected_versions）。dedup复核：NewBeeMall/AJ-Report/JSF/汉王等均为具体产品实例、本卡为容器层根因，非同链；dup-scan 无 pair。未验证点：未复跑调试环境。
---

## 一句话结论

Tomcat 的 `CoyoteAdapter` 在路由前依次调用 `parsePathParameters()` 和 `normalize()`：前者把路径段中的 `;参数` 整体丢弃，后者把 `\` 换成 `/`、把 `//` 合并为 `/`、去掉 `/./` 并用覆盖式回溯处理 `/../`。因此安全检查看到的原始 URI/后缀与 Tomcat 最终路由的路径可以不一致——`/sql_vuln/…;favicon.ico` 对按后缀白名单放行的 WAF 是 `.ico`，对 Tomcat 是去掉分号参数后的业务路径；`/;/admin`、`/aaa/../admin` 对 `getRequestURI()` 判权是别的前缀，对 Tomcat 则是 `/admin`，由此产生 SQL 注入绕过与鉴权绕过。

## 原理

- **两个函数的执行顺序**：`CoyoteAdapter.service()` 中先 `parsePathParameters(req, request)`，再做 URL 解码，最后 `normalize(req.decodedURI())` 检查归一化是否成功。分号处理在前，点段/斜杠归一化在后。
- **parsePathParameters 的行为**：若 URI 中不含 `;` 直接返回；含 `;` 时逐段处理——取分号后、下一个 `/` 前的 `pv`，用类似 memmove 的覆盖操作把该段剩余字节前移，等于从路径中删除 `;pv`。例如 `/123;456/../index.jsp` 被改写成 `/123/../index.jsp`（后续再归约为 `/index.jsp`）。因此 `;` 之后的内容不会出现在应用最终看到的路径里。
- **normalize 的行为**：按顺序处理四类情况——反斜杠替换为斜杠（`ALLOW_BACKSLASH` 时）、连续斜杠合并、`/./` 去点、`/../` 回溯上层目录（在路径开头出现 `..` 时拒绝以防逃出 context）。`normalize` 内部做 `decodedURI()`，因此百分号编码的变体（如 `/%2e;/`）在这一步被解码后再归一化；而 `parsePathParameters` 处理的是解码前的原始字节，两步对编码的处理差异本身又扩大了变形空间。
- **为什么能够绕过安全检查**：安全设备/过滤器/框架通常用原始请求行、`getRequestURI()`、后缀或前缀做匹配，而 Tomcat 是唯一最终决定“路由到哪个 servlet/文件”的组件。两者看到的字符串不同，就形成了“检查的路径 ≠ 执行的路径”的解析差异（parser differential）。
- **后缀白名单绕过**：把 `;favicon.ico` 附在路径最后一段（分号参数必须位于 path 段才会被 `parsePathParameters` 丢弃；放在 query 里不生效），WAF 看到 `.ico` 后缀放行，Tomcat 去掉分号参数后按原业务路径执行，注入载荷得以通过。
- **鉴权绕过**：应用用 `request.getRequestURI()` 与受保护路径比较（如要求等于 `/admin` 才拦），`/;/admin`、`/aaa/../admin` 的原始 URI 不等于 `/admin` 被放行，归一化后 Tomcat 实际访问 `/admin`。这是 Shiro CVE-2020-1957（< 1.5.2）、CVE-2020-11989（< 1.5.3）、CVE-2020-13933（< 1.6.0）一类问题的共同根因。

## 触发条件

- Web 应用部署在 Tomcat（或复刻其解析逻辑的容器/网关组合）上，路径参数（`;`）默认开启。
- 存在基于原始 URI、后缀、前缀或字符串包含的安全检查（WAF 白名单、鉴权 filter、拦截器），且未做与容器一致的归一化。
- 目标接口本身存在注入/敏感操作，或受保护路径可由归一化后的请求命中。
- 反代/网关与 Tomcat 对 `;`、`.`、`..`、编码的处理不一致时，攻击面更大。

## 利用步骤

1. 探测解析行为：对同一资源分别请求 `/`、`/;/`、`/./`、`/../`、`/..;/`、`//` 等形态，观察状态码/内容差异，确认哪些变体被容器接受并路由到同一资源。
2. 若存在后缀白名单类 WAF：在业务路径最后一段附上 `;favicon.ico` 等白名单后缀（保持 payload 在 path 段），例如 `/sql_vuln/id=1 and 1=1;favicon.ico`，让 WAF 按 `.ico` 放行、Tomcat 去掉分号参数后执行原路径。
3. 若存在基于 `getRequestURI()` 的鉴权：用 `/;/admin`、`/aaa/../admin`、`/.;/admin` 等变体访问受保护路径；应用判权看到的是带分号/点段的原始 URI，Tomcat 归一化后路由到 `/admin`。
4. 根据目标做变形：`/aaa;bbb/../`、`/aaa/..;/`、`/aaa;../..;/`、`/.;/aaa/../`、`/%2e;/` 等，逐个测试 WAF/过滤器与容器的接受情况。
5. 绕过成功后按原漏洞（SQL 注入、未授权接口、敏感文件）继续利用；记录哪个变体同时满足“骗过检查”和“被容器正确路由”。

## PoC

```text
# 基线（被拦）
GET /admin HTTP/1.1
GET /sql_vuln/id=1+and+1=1 HTTP/1.1

# 后缀白名单绕过：分号参数位于 path 段，被 Tomcat 丢弃，WAF 看到 .ico
GET /sql_vuln/id=1+and+1=1;favicon.ico HTTP/1.1

# getRequestURI 判权绕过：原始 URI 不等于 /admin，归一化后路由到 /admin
GET /;/admin HTTP/1.1
GET /aaa/../admin HTTP/1.1
GET /.;/admin HTTP/1.1
```

原文给出的可访问主页变体集合（均经 `parsePathParameters` 与 `normalize` 后落到 `/`）：

```text
//
/./
/.;/
/aaa/../
/;aaa
/aaa;bbb/../
/aaa;bbb/.././
/aaa/..;./
/aaa;../..;/
/.;/aaa/../
/%2e;/
```

## 变体与关联

- 与 [[web-generic-auth-hanvon-eface-whitelist-contains-semicolon-path-bypass]]、[[web-java-component-jsherp-filter-prefix-normalization-plugin-rce]]、[[web-generic-auth-tmall-adminpermissionfilter-contains-login-account-bypass]] 等的关系：那些是具体产品/过滤器上的实例（`contains` 白名单、前缀白名单、`getRequestURI` 判断），本卡给出 Tomcat 容器层的根因与通用变形集合，可作为它们的原理底座。
- 与 [[web-java-component-tomcat-manager-status-semicolon-proxy-bypass-gitbucket-leak]] 的关系：该卡用 `/manager/status/..;/html` 绕过反代对 `/manager/html` 的 403，是本节机制在 Manager 场景的具体应用。
- 变体：Spring Security/Shiro/自研 Filter 使用 `getServletPath`/`getPathInfo`/`getRequestURI` 的不同取值时，命中变体不同；反代与 Tomcat 的编码/分号处理差异还可组合出双重编码、`;` 与 `..` 交替等形态。
- 边界：Tomcat 10+ 对 `checkNormalize` 等逻辑有调整，`ALLOW_BACKSLASH`、`encodedSolidusHandling` 等配置会影响具体变体；容器前有独立归一化的网关、或应用自身先归一化再判权时失效。

## 检测与防御

- 根因修复：安全判断必须使用与容器路由一致的归一化路径——先解码、处理 `;` 路径参数、合并斜杠、归约 `.`/`..`、统一反斜杠，再做白名单/鉴权；不要用原始 URI、后缀或 `contains` 做安全边界。
- 网关/WAF：对 `;`、`..;/`、`%2e`、`//`、反斜杠等形态做归一化后再匹配；后缀白名单改为“完整路径精确匹配”；对同一路径的多种变体做一致性测试。
- 应用：拒绝带 `;` 等异常路径参数的请求，或在 Filter/Valve 中基于归一化后的 URI 做鉴权；升级修复了 Shiro 一类解析差异 CVE 的组件版本。
- 检测：访问日志中出现 `/;/`、`..;/`、`/./`、多重斜杠、`%2e;` 等异常路径，且最终状态码为 200 或以受保护资源响应；同源短时间内同一资源的多变体探测。
