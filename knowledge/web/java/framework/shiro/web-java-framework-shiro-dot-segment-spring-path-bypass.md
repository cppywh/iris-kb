---
id: web-java-framework-shiro-dot-segment-spring-path-bypass
title: Shiro /hello/%2e 尾点段绕过：Shiro 归一化为 /hello 命中 anon，Spring Boot >2.3.0 仍路由到 /hello/{name}（CVE-2020-17510）
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-dot-segment-spring-path-differential-bypass
aliases:
- CVE-2020-17510
- Shiro %2e 绕过
- 尾部点段绕过
- ShiroUrlPathHelper
- /hello/%2e
- 点号路径绕过
tags:
- java
- shiro
- spring
- spring-boot
- auth-bypass
- path-parsing
- percent-encoding
- access-control
- cve
cve:
- CVE-2020-17510
affected_versions: Shiro < 1.7.0（原文明确；1.7.0 补丁需正确配置 ShiroUrlPathHelper 且仍受 PathPattern/Spring 版本问题影响）
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:52:12+08:00'
  notes: 已对照原文核对：版本 Shiro<1.7.0 与原文一致，affected_versions 已按原文设置并注明 1.7.0 补丁配置前提；Shiro 侧 /hello/%2e→/hello 归一化、Spring Boot >2.3.0.RELEASE 才路由到 /hello/{name}、1.7.0 ShiroUrlPathHelper/ShiroRequestMappingConfig 与 PathPattern 问题、1.7.1 二次校验，均与正文一致（17510 相关图为远程 alter1125.github.io 链接，本地未下载）。dedup 候选 spring-path-auth-bypass 仅覆盖 1957/11989/13933/17523，不含 17510，独立成卡理由成立。PoC 未复跑。
---

## 一句话结论

在 Shiro + Spring 应用中，受保护路径 `/hello/* = authc` 下，请求 `/hello/%2e`：Shiro 解码并标准化后得到 `/hello/.` → `/hello`，与 `/hello/*` 不匹配而落到 `/** = anon` 放行；Spring Boot 版本 **大于 2.3.0.RELEASE** 时，Spring 侧最终按 `/hello/.` 路由到 `/hello/{name}`，于是未授权访问受保护接口（CVE-2020-17510，Shiro < 1.7.0）。

## 原理

- **Shiro 侧路径处理（1.6.0，CVE-2020-13933 补丁之后）**：`getPathWithinApplication` 取 `request.getRequestURI()`，经 `removeSemicolon` 去分号、`normalize` 标准化。`normalize` 会把 `/hello/.` 收敛为 `/hello`（`. ` 段被消掉）。Ant 规则 `/hello/*` 要求 `/hello/` 后还有一段，`/hello` 不匹配，继续匹配到 `/** = anon`，鉴权被绕过。
- **Spring 侧差异**：Spring Boot ≤ 2.3.0.RELEASE 时 `alwaysUseFullPath` 默认 false，会取 servletPath 并做解码/跨目录处理，`/hello/%2e` 最终被规范化为 `/hello`，没有 Controller 与之匹配；Spring Boot > 2.3.0 时路径解析顺序变为先标准化 `/hello/%2e`、再解码为 `/hello/.`，能够匹配 `@GetMapping("/hello/{name}")` 的 `{name}` 段，从而把请求路由到受保护接口。
- **payload 家族**：`/%2e`、`/%2e/`、`/%2e%2e`、`/%2e%2e/` 均可尝试；核心是让 Shiro 标准化后丢掉 `.` 段、而 Spring 保留一个可被路径变量匹配的段。
- **修复与补丁问题**：
  - 1.7.0 新增 `ShiroUrlPathHelper`（`UrlPathHelper` 子类，重写 `getPathWithinApplication`/`getPathWithinServletMapping`），让 Spring 与 Shiro 使用一致的路径判断；但官方要求使用 `shiro-spring-boot-web-starter` 或手动加入 `ShiroRequestMappingConfig`，否则升级 1.7.0 后原 payload 仍可绕过。
  - 新版本 Spring 使用 `initLookupPath()`：当 `usesPathPatterns()==true` 时走 `ServletRequestPathUtils`/`PathPattern` 分支，绕过 `ShiroUrlPathHelper`，修复可能失效。
  - 文章认为 1.7.1 才是真正修复：依次对原始 URI 和去掉尾部斜线的 URI 做验证，避免尾斜杠/点段归一化造成不匹配。
- **为什么成立**：仍是鉴权组件与路由组件对同一路径的规范化结果不一致；`%2e`（点段）只是又一种能让两侧产生差异的路径形式，且对 Spring Boot 版本有额外要求。

## 触发条件

- Shiro < 1.7.0；或升级到 1.7.0 但未使用 starter/未配置 `ShiroRequestMappingConfig`，或 Spring 使用 PathPattern 分支绕过 `ShiroUrlPathHelper`。
- 应用配置了受保护的 Ant 规则（如 `/hello/* = authc`）和兜底放行 `/** = anon`，且存在可被路径变量匹配的 Controller（如 `/hello/{name}`）。
- Spring Boot > 2.3.0.RELEASE（否则 Spring 侧标准化后没有匹配路由，攻击不成功）。
- 容器/框架允许 `%2e` 编码进入路径并解码。

## 利用步骤

1. 确认 Shiro 版本与规则：未登录访问 `/hello/xxx` 被拒绝，说明 `/hello/*` 受保护。
2. 请求 `/hello/%2e`（或 `/%2e/`、`/%2e%2e`、`/%2e%2e/` 变体）。
3. 观察 Shiro 侧：`normalize` 后 `/hello` 不匹配 `/hello/*`，落到 `/** = anon`；Spring 侧 Boot > 2.3.0 时匹配 `/hello/{name}`，返回受保护内容。
4. 若直接返回 404，说明 Spring Boot ≤ 2.3.0 或路由不匹配；若返回登录页，检查 Shiro 版本/补丁配置与规则顺序。
5. 成功后访问受保护功能；可结合其他 Shiro 鉴权绕过变体扩大面。

## PoC

配置与 Controller（文章）：

```java
map.put("/hello/*", "authc");
```

```java
@GetMapping("/hello/{name}")
public String hello(@PathVariable String name) {
    return "hello";
}
```

请求：

```http
GET /hello/%2e HTTP/1.1
Host: target:8080
```

可替换的 payload：

```text
/hello/%2e
/hello/%2e/
/hello/%2e%2e
/hello/%2e%2e/
```

判定：未登录访问 `/hello/abc` 被拒绝，而 `/hello/%2e` 返回 200 受保护内容。调试可见 Shiro 侧 requestURI 标准化为 `/hello`，Spring 侧 servletPath/lookupPath 为 `/hello/.`。

## 变体与关联

- 变体：`.`/`..` 段的数量、尾部是否带 `/`、与其他编码（`%2f`、`%252e`）组合；不同 Spring Boot 版本表现不同，需按目标调整。
- 关联：[[web-java-framework-shiro-spring-path-auth-bypass]] 覆盖 CVE-2020-1957/11989/13933/17523 的分号、双重编码与空白 trim 差异；本卡是同一 Shiro-Spring 路径差异家族中的 `%2e` 点段变体，触发条件额外要求 Spring Boot > 2.3.0，且涉及 1.7.0 `ShiroUrlPathHelper` 与 PathPattern 的修复绕过问题。
- 关联：[[web-java-framework-shiro-trailing-slash-rule-order-anon-bypass]]（CVE-2021-41303）是后续版本二次匹配逻辑的绕过；两者常被连续升级/测试。
- 边界：Spring Boot ≤ 2.3.0 时该 payload 在 Spring 侧无法匹配路由；Shiro 1.7.0+ 正确配置 `ShiroRequestMappingConfig` 且 Spring 不走 PathPattern 时修复生效；WAF 拒绝 `%2e`/`%2f` 时失败。

## 检测与防御

- 修复：升级 Shiro 至 1.7.0 并按官方要求配置 `shiro-spring-boot-web-starter` 或 `ShiroRequestMappingConfig`；更稳妥升级到 1.7.1+（同时校验原始 URI 与去尾斜线 URI）。
- 防御：鉴权与路由统一路径规范化（拒绝 `.`/`..`/编码点段/多重编码）；Spring 使用 `PathPatternParser` 时确认 Shiro 的 UrlPathHelper 仍然生效；关键接口在 Shiro 之外做二次鉴权；默认拒绝而非 `/** = anon`。
- 检测：请求路径出现 `%2e`、`%2e%2e`、`/.`、`/..` 及其编码变体；同一受保护前缀带/不带点段时响应差异；Shiro 放行但 Spring 路由到 Controller 的日志。
- 检测：检查 Shiro 1.7.0 项目是否引入 `ShiroRequestMappingConfig`、Spring 是否启用 PathPattern 导致 `ShiroUrlPathHelper` 未生效。
