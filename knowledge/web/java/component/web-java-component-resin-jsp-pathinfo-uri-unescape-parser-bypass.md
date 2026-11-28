---
id: web-java-component-resin-jsp-pathinfo-uri-unescape-parser-bypass
title: Resin 解析漏洞：*.jsp 正则匹配含 path-info 的 URI 与 %uXXXX 解码绕过 URL 过滤
type: scenario
domain: web
path: web/java/component
technique: resin-jsp-pathinfo-uri-unescape-parser-bypass
aliases:
- Resin 解析漏洞
- Resin JSP path-info
- webshell.jsp/123.txt
- '%u0077 解码绕过'
- Resin InvocationDecoder
- QuercusServlet 解析 PHP
- resin-jsp servlet-mapping
tags:
- java
- resin
- caucho
- jsp
- path-info
- uri-decoding
- waf-bypass
- quercus
- php
- parser
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V769
  verified_at: '2026-11-14T17:18:01+08:00'
  notes: 已对照原文与 12 张截图逐项核对：图01 调试 WebApp.buildInvocation、getContextURI()=/webshell.jsp/123.txt；图02/04 ServletMapper.mapServlet 中 stripPathParameters 与 servletMap=ServletMapping[url-pattern=*.jsp,name=resin-jsp]；图03 正则 .jsp(?=/)|^.*\.jsp\z；图05 servletName=resin-jsp、class=com.caucho.jsp.JspServlet、servletPath=/webshell.jsp；图06-08 FilterChain→PageFilterChain.compilePage；图09 app-default.xml 中 *.jsp/*.jspx 及 quercus_disable 条件下 *.php→resin-php；图10 UrlMap.addRegexp 追加 (?=/)|...\z；图11 /untitled/shell.php 返回 Quercus PHP 5.5.0 信息页；图12 normalizeUri 对 /..; 抛 BadRequestException。%uXXXX 解码、1024 长度限制、/; 拒绝、..;/ 不适用等与原文一致；调试环境为 Resin 4.0.62（截图可见），原文未显式标注受影响版本区间，故未设 versions，卡片已注明测试版本。dedup recommendation=new，候选均 new/related（JFinal 编码、Resin 内存马、Spring/Openfire %u002e 等），非同链。
---

## 一句话结论

Resin 4.x 把 `*.jsp` 映射到 JSP Servlet 时使用的正则不是简单的后缀判断，而是 `^.*\.jsp(?=/)|^.*\.jsp\z`：只要 URI 中出现 `.jsp` 且其后跟着 `/`（或正好以 `.jsp` 结尾）就会命中，因此 `/webshell.jsp/123.txt` 仍被当作 JSP 请求，由 `resin-jsp` 编译并执行 `webshell.jsp`——URL 路径信息（path-info）可用来绕过只匹配“以 .jsp 结尾”的 WAF/鉴权规则。同时 `InvocationDecoder.normalizeUriEscape` 会解码 `%uXXXX`（UTF-16 转义），只处理 `%XX` 的防护可被绕过；默认配置还会把 `.php` 映射到 QuercusServlet 执行 PHP。

## 原理

- **路由到 JSP Servlet 的正则**：`WebApp.buildInvocation` → `ServletMapper.mapServlet` 为 `*.jsp` 生成匹配正则；`UrlMap` 对带通配符的 pattern 追加 `(?=/)|...\z`，使 `^.*\.jsp(?=/)|^.*\.jsp\z` 同时匹配“`.jsp` 后面还有路径”与“以 `.jsp` 结尾”。所以请求 `/webshell.jsp/123.txt` 时 `contextURI` 为 `/webshell.jsp/123.txt`，`Invocation.stripPathParameters` 得到 `/webshell.jsp`，servlet 映射为 `url-pattern=*.jsp, name=resin-jsp`，最终 `PageFilterChain` 编译执行该 JSP。
- **为什么这是解析/过滤绕过**：很多 WAF、反代与鉴权规则只检查 URI 是否以 `.jsp`/`.jspx` 结尾，或对 `.jsp` 路径做精确匹配；Resin 的 path-info 处理让 `.jsp` 后面可以跟任意 `/...`，于是受保护的 JSP 可被以不同 URL 访问，绕过基于 URL 后缀的访问控制。前提是目标上存在可执行 JSP（已有或上传），本特性负责“让执行入口不被规则识别”。
- **`%uXXXX` 解码**：`InvocationDecoder.splitQueryAndUnescape` 调用 `normalizeUriEscape`；遇到 `%`（ASCII 37）后若下一字符是 `u`（117），`scanUriEscape` 取其后 4 个十六进制字符组成一个 UTF-16 字符（`%u0077` → `w`）；否则按 `%XX` 解码为字节再按请求编码转换。于是 `/untitled/%u0077%u0065%u0062...` 最终被还原为 `/untitled/webshell.jsp/123.txt`，而只解码 `%XX` 的 WAF 看到的是不含 `.jsp` 字面量的编码串。
- **路径规范化限制**：`normalizeUri` 限制 URI ≤ 1024 字符；`/` 后不允许 `;`（`/;` 报错），所以常见 Shiro 式 `..;/` 不适用；`/.` 在满足后续字符条件时可被处理，`/../` 会被折叠。绕过不需要这些手法，只用 `.jsp/` path-info 与 `%u` 编码。
- **Quercus 执行 PHP**：默认 `app-default.xml` 中有 `url-pattern=*.php → servlet-name=resin-php`（`QuercusServlet`，受 `quercus_disable` 条件控制）；若未禁用，Resin 会在 Java 进程内解析执行 PHP。文中 `/untitled/shell.php` 成功返回 Quercus 的 PHP 信息页（PHP 5.5.0），说明在 Resin 上 `.php` 后缀同样可作为 WebShell 入口，不局限于 `.jsp`。
- 文中调试运行环境为 Resin 4.0.62（原文未标注受影响版本区间，仅以此版本复现）。

## 触发条件

- 目标使用 Resin（文中为 4.x）作为 Web 容器，且存在 `*.jsp` 的 `servlet-mapping`（默认配置包含）。
- 目标上已有可执行的 JSP 文件（上传/已有功能），或可通过上传/写入功能落一个 JSP；本特性用于让访问路径绕过 URL 级过滤，而不是让任意后缀文件变成 JSP。
- 前端 WAF/鉴权只解码 `%XX` 或只匹配 `.jsp` 结尾；若中间层做了完整 `%u` 解码与规范化，则 `%u` 绕过失效。
- 若利用 `.php`，需 `quercus_disable` 未开启且 QuercusServlet 已随默认配置加载。

## 利用步骤

1. 确认目标为 Resin（响应头/错误页/默认路径特征），并确认应用可访问的 JSP 路径。
2. 直接请求带 path-info 的 JSP：`GET /<app>/webshell.jsp/123.txt`；观察是否与 `/webshell.jsp` 行为一致（返回 JSP 输出而非 404）。
3. 若前端拦截 `.jsp` 字面量，使用 `%uXXXX` 编码整个路径：
   `GET /<app>/%u0077%u0065%u0062%u0073%u0068%u0065%u006c%u006c%u002e%u006a%u0073%u0070%u002f%u0031%u0032%u0033%u002e%u0074%u0078%u0074`
   解码后等价于 `/webshell.jsp/123.txt`。
4. 若目标默认启用 Quercus，尝试 `GET /<app>/shell.php` 访问 PHP WebShell，确认返回 PHP 执行结果（如 phpinfo/命令输出）。
5. 结合上传功能：让最终落地的文件名/路径包含可执行扩展名，再用带 path-info 的 URL 访问以绕过前端 URL 规则；若上传本身强校验，需要另找写入点。
6. 成功后按常规 WebShell 操作（命令执行/文件管理），注意 Resin 进程权限与 JSP 编译缓存。

## PoC

```http
# 1) path-info 访问 JSP（绕过只匹配 .jsp 结尾的规则）
GET /untitled/webshell.jsp/123.txt HTTP/1.1
Host: target:8088

# 2) %uXXXX 编码同一路径（绕过只解码 %XX 的 WAF）
GET /untitled/%u0077%u0065%u0062%u0073%u0068%u0065%u006c%u006c%u002e%u006a%u0073%u0070%u002f%u0031%u0032%u0033%u002e%u0074%u0078%u0074 HTTP/1.1
Host: target:8088

# 3) 默认配置下 Quercus 解析 PHP
GET /untitled/shell.php HTTP/1.1
Host: target:8088
```

## 变体与关联

- Tomcat 的 `;` 矩阵参数/`..;/` 路径绕过与 Resin 不同：Resin 的 `normalizeUri` 明确拒绝 `/;`，不能用同一 payload；本卡利用的是 `*.jsp` 正则允许 `.jsp/` 后接 path-info。
- 同类的容器解析/路径规范化问题可参考 Spring `%u002e` 路径穿越（`web-java-framework-spring-ghost-bits-path-traversal`）与 Openfire `%u002e` 认证绕过（`web-java-component-openfire-cve-2023-32315-authcheckfilter-u002e-traversal`）：它们都利用下层对 Unicode 转义的解码差异。
- Resin 上的后利用（内存马/回显）见 `web-java-component-resin-filter-memshell-webapp-addfiltermapping`、`web-java-component-resin-request-response-echo-threadlocals-servletinvocation-tcpsocketlink`。
- Quercus 让 `.php` 在 Java 容器中执行，可作为上传扩展名选择与 WAF 规则盲区（Java 站点常只防 `.jsp`）。

## 检测与防御

- 升级到修复该映射/规范化行为的 Resin 版本；若无法升级，在反向代理/WAF 层对 URI 做完整规范化（先解码 `%uXXXX`、多重 `%XX`，再统一小写与路径折叠），并拒绝 `.jsp/` 后带额外 path-info 的请求。
- 鉴权不要依赖 URL 后缀或字符串精确匹配；对受保护资源按真实文件路径/路由做授权。
- 文件上传严格白名单扩展名并对落盘路径做规范化，禁止在 Web 目录写入可执行脚本；上传目录禁止脚本解析。
- 不需要 PHP 支持时设置 `quercus_disable`，移除 `.php` servlet-mapping；限制 JSP 编译权限与 WebShell 行为（ProcessBuilder/Runtime 调用）检测。
- 日志/WAF 规则同时覆盖 `%uXXXX` 编码、`.jsp/` path-info、`..;/` 等容器差异手法；监控对同一 JSP 的异常路径访问与 JSP 编译缓存新增文件。
