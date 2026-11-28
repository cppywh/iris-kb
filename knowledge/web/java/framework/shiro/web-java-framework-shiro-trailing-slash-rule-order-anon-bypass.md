---
id: web-java-framework-shiro-trailing-slash-rule-order-anon-bypass
title: Shiro 尾斜杠二次匹配改写 URI：/admin/page/ 先命中 /admin/* 后按去尾路径取到 anon 规则（CVE-2021-41303）
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-trailing-slash-rematch-anon-bypass
aliases:
- CVE-2021-41303
- Shiro 尾斜杠绕过
- requestURINoTrailingSlash
- filterChainManager.proxy
- 规则顺序绕过
tags:
- java
- shiro
- auth-bypass
- trailing-slash
- filter-chain
- path-normalization
- cve
cve:
- CVE-2021-41303
affected_versions: Shiro < 1.8.0（原文明确；本卡针对 1.7.1 引入的二次匹配逻辑）
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:52:06+08:00'
  notes: 已对照原文及本地图核对：版本 Shiro<1.8.0 与原文一致，affected_versions 已设置；原文 41303 章节图片为 alter1125.github.io 远程链接、本地未下载，按正文核对二次匹配逻辑与 proxy(requestURINoTrailingSlash)。修正机制表述：DefaultFilterChainManager#getChain 是按 chainName 在 filterChains map 中直接取链，而非按规则顺序重新匹配；anon 结果不变。dedup 候选为其他 Shiro 路径差异卡，非同一链；PoC 未复跑。
---

## 一句话结论

Shiro 1.7.1 为处理尾斜杠引入了二次匹配：当 `pathPattern` 与原始 `requestURI` 不匹配时，改为与去掉尾部 `/` 的 `requestURINoTrailingSlash` 比较，命中后却把**去掉尾斜杠的 URI**而不是匹配到的 `pathPattern` 传给 `filterChainManager.proxy`；于是请求 `/admin/page/` 先绕过 `/admin/* = authc` 的首轮匹配，再用 `/admin/page` 作为链名直接从已注册 filter chain 映射中取到 `/admin/page = anon` 的匿名链放行（CVE-2021-41303，影响 < 1.8.0）。

## 原理

- **1.7.1 的 getChain 逻辑**：`PathMatchingFilterChainResolver#getChain` 遍历配置的 `pathPattern`，先用原始 `requestURI` 做 `pathMatches`；若不匹配，再尝试去掉尾部斜线的 `requestURINoTrailingSlash`。二次比较命中时，代码执行：
  ```java
  filterChainManager.proxy(originalChain, requestURINoTrailingSlash);
  ```
  即用去掉尾斜杠的 URI 重新去管理器中找 filter chain，而不是使用刚刚匹配成功的 `pathPattern`。
- **规则顺序决定结果**：配置按声明顺序遍历，例如：
  ```
  /admin/* = authc
  /admin/page = anon
  ```
  请求 `/admin/page/` 时，首轮 `requestURI` 带尾斜杠，`/admin/*` 的 `*` 不能跨过尾部 `/`（Ant 语义下一段匹配不包含结尾空段），`/admin/page = anon` 也不匹配，循环未命中；进入二次比较时，`/admin/page` 与 `/admin/*` 匹配成功并跳出循环，但 `proxy` 的参数是 `/admin/page`。`DefaultFilterChainManager#getChain("/admin/page")` 以该字符串为 key 从已注册的 filterChains 映射中直接取链（不是再按规则顺序匹配），取到的是 `/admin/page = anon` 的匿名链，而不是刚刚命中的 `/admin/*` authc 链，最终以匿名链放行。
- **为什么是漏洞**：鉴权判断用的路径（`/admin/page/` 匹配 `/admin/*`）与实际取链用的路径（`/admin/page` 命中 anon）不一致，规则的先后顺序被绕过；Spring 端仍把 `/admin/page/` 路由到 `/admin/page`，受保护资源被未授权访问。
- **修复**：1.8.0 将 `proxy` 的第二个参数改为 `pathPattern`，直接用配置中的受保护规则名取链，不再用被改写的 URI 二次匹配。

## 触发条件

- Shiro 版本 < 1.8.0（1.7.1 引入二次匹配逻辑后到 1.7.x 均受影响；1.7.0 及更早的绕过面见 CVE-2020-17510 等）。
- 应用使用 Shiro path-based filter chain，并存在「粗粒度受保护规则 + 细粒度匿名规则」的顺序配置（如 `/admin/* = authc` 后声明 `/admin/page = anon`）。
- 受保护资源可通过尾部 `/` 访问，且 Spring/容器会把 `/admin/page/` 路由到 `/admin/page`。
- 应用没有在 Shiro 之外做独立鉴权或统一路径规范化。

## 利用步骤

1. 确认目标使用 Shiro 并探测规则：未登录访问 `/admin/page` 应被拒绝，访问 `/admin/page/` 观察是否直接返回内容。
2. 构造带尾斜杠的受保护路径，例如 `/admin/page/`；若存在多层路径可尝试 `/admin/sub/page/`。
3. 观察响应：如果返回受保护页面/JSON 而不是登录跳转，即绕过成功。
4. 结合业务功能进一步操作；失败时检查规则声明顺序（粗规则是否在细匿名规则之前）与 Spring 版本的路由行为。

## PoC

配置示例（文章）：

```java
map.put("/admin/*", "authc");
map.put("/admin/page", "anon");
```

请求：

```http
GET /admin/page/ HTTP/1.1
Host: target:8080
Cookie: JSESSIONID=<session>
```

预期：未登录/低权限用户可直接得到 `/admin/page` 的内容；直接访问 `/admin/page` 则被要求登录。调试可见 `requestURI = /admin/page/`、二次匹配 `pathPattern = /admin/*` 通过，但 `proxy` 参数为 `/admin/page`，最终命中 `anon`。

## 变体与关联

- 变体：把细粒度匿名规则放在前面会改变匹配顺序，需按目标实际配置尝试；尾斜杠可叠加在任意受保护子路径上；多级 `//` 与编码斜杠在不同容器下效果不同。
- 关联：[[web-java-framework-shiro-spring-path-auth-bypass]] 覆盖 Shiro 与 Spring 的 `;`/编码/trim 差异（CVE-2020-1957/11989/13933/17523）；本卡根因在 Shiro 自身的二次匹配逻辑，不依赖 Spring 路径差异。
- 关联：[[web-java-framework-shiro-uri-contextpath-normalization-auth-bypass]] 是更早的路径未标准化绕过；本卡是 1.7.1 引入新逻辑后产生的回归。
- 边界：1.8.0 修复后 `proxy` 使用 `pathPattern`，尾斜杠不再改变取链结果；若规则使用精确匹配且没有粗粒度通配，二次匹配也无可利用的顺序差异。

## 检测与防御

- 修复：升级 Shiro 至 1.8.0 或更高。
- 防御：鉴权规则采用默认拒绝 + 精确白名单，避免「粗通配 authc + 细匿名」的顺序依赖；在 Shiro 之外对关键接口做二次鉴权；统一去掉尾部斜杠后再匹配。
- 检测：请求路径以 `/` 结尾且命中受保护前缀（如 `/admin/.../`）但返回 200；对比同一路径带/不带尾斜杠的响应差异；Shiro 规则变更审计。
