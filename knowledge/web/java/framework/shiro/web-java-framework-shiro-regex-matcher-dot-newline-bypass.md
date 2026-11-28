---
id: web-java-framework-shiro-regex-matcher-dot-newline-bypass
title: Shiro RegExPatternMatcher 未启用 DOTALL：%0a/%0d 让正则 . 不匹配导致鉴权绕过（CVE-2022-32532）
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-regex-dotall-newline-bypass
aliases:
- CVE-2022-32532
- RegExPatternMatcher 绕过
- Shiro 正则绕过
- Pattern.DOTALL
- '%0a 绕过'
- '%0d 绕过'
tags:
- java
- shiro
- auth-bypass
- regex
- dotall
- newline
- access-control
- cve
cve:
- CVE-2022-32532
affected_versions: Shiro < 1.9.1（原文明确）
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:52:08+08:00'
  notes: 已对照原文核对：版本 Shiro<1.9.1 与原文一致，affected_versions 已设置；正文 matches() 无 DOTALL、%0a/%0d 解码后 . 不匹配、1.9.1 改 Pattern.DOTALL 均一致（32532 图多为远程链接，本地未下载）。修正变体清单：Java 行终结符为 \n/\r/\u0085/\u2028/\u2029，%0b/%0c 并非行终结符且 . 默认可匹配，已从绕过变体与检测清单移除。与 Spring Security CVE-2022-22978 regexMatchers 卡为不同框架/不同 CVE，非重复。PoC 未复跑。
---

## 一句话结论

当 Shiro 使用 `RegExPatternMatcher` 配置了含 `.` 的正则保护规则（如 `/alter/.*`）时，`Pattern.compile(pattern)` 默认不启用 `DOTALL`，而 Java 正则的 `.` 不匹配换行符 `\n`/`\r`；攻击者在路径中插入 URL 编码的 `%0a`/`%0d`，解码后正则 `matches()` 失败、Shiro 认为该路径不匹配保护规则而放行，Spring 仍把该路径路由到受保护 Controller（CVE-2022-32532，影响 < 1.9.1）。

## 原理

- **RegExPatternMatcher 的实现**：
  ```java
  public boolean matches(String pattern, String source) {
      Pattern p = Pattern.compile(pattern);
      Matcher m = p.matcher(source);
      return m.matches();
  }
  ```
  `Pattern.compile` 未传 `Pattern.DOTALL`；Java 中 `.` 默认不匹配行终结符（`\n`、`\r`、`\u0085`、`U+2028`、`U+2029`）。
- **matches() 要求全串匹配**：`m.matches()` 要求整个 source 都匹配正则。规则 `/alter/.*` 对正常路径 `/alter/aaa` 匹配成功；对解码后含换行的 `/alter/a\naa`，`.*` 无法跨过 `\n`，整个匹配失败，Shiro 判定该请求不受该规则保护。
- **URL 编码把换行带进路径**：请求 `/alter/a%0aaa`，Servlet 容器/Shiro 解码后路径为 `/alter/a\naa`（`%0d` 同理），Shiro 的 RegExPatternMatcher 匹配失败、跳过保护；Spring 的 `@RequestMapping("/alter/{value}")` 仍按路径变量匹配并进入 Controller，`value` 为 `a\naa`。
- **为什么只在特定配置成立**：只有使用 `RegExPatternMatcher`（而非默认 AntPathMatcher）且规则为正则、包含能受换行影响的 `.` 时才成立；修复方式是 `Pattern.compile(regex, Pattern.DOTALL)`，让 `.` 匹配包括行终结符在内的任意字符，使带换行的路径仍命中保护规则。
- **文章给出的边界**：该漏洞限制较多——必须配置 `RegExPatternMatcher`，且正则中包含 `.`；普通 Ant 规则不受影响。

## 触发条件

- Shiro 版本 < 1.9.1。
- 应用显式使用 `RegExPatternMatcher` 作为 Shiro 的 path matcher，并对受保护接口配置了含 `.` 的正则规则（如 `manager.addToChain("/alter/.*", "myFilter")`）。
- 受保护 Controller 的路由能接受换行字符作为路径变量/路径的一部分（Spring 路由 `/alter/{value}`）。
- 容器/框架不会在路由前拒绝 `%0a`/`%0d` 解码出的控制字符。

## 利用步骤

1. 确认 Shiro 使用正则匹配：观察配置/管理代码中的 `RegExPatternMatcher`、`addToChain` 正则规则。
2. 正常访问受保护路径 `/alter/aaa`，确认被拒绝（登录跳转/403）。
3. 在路径变量中插入 URL 编码换行：请求 `/alter/a%0aaa` 或 `/alter/a%0daa`；Shiro 解码后得到含 `\n`/`\r` 的路径，正则 `/alter/.*` 因 `.` 不匹配换行而失败，请求被放行。
4. 观察响应：Controller 返回内容（文章为「绕过成功」+ 路径变量），说明鉴权被绕过。
5. 对实际受保护接口替换路径与换行位置，扩大访问面。

## PoC

配置（文章，`myFilter` 为需要鉴权的过滤器）：

```java
manager.addToChain("/alter/.*", "myFilter");
```

Controller：

```java
@RequestMapping(path = "/alter/{value}")
public String alter(@PathVariable String value) {
    return "绕过成功" + value;
}
```

请求：

```http
GET /alter/a%0aaa HTTP/1.1
Host: target:8080

GET /alter/a%0daa HTTP/1.1
Host: target:8080
```

正常 `/alter/aaa` 被拒绝；上述两条请求匹配失败后放行并进入 Controller。

## 变体与关联

- 变体：`%c2%85`（U+0085）、`%e2%80%a8`（U+2028）、`%e2%80%a9`（U+2029）等其他 Java 行终结符同样不被 `.` 匹配，可按目标容器解码行为尝试；`%0b`/`%0c` 不是 Java 行终结符，`.` 默认可匹配，不能用于本绕过。
- 变体：正则中 `[^x]`、`\s` 等字符类与换行的交互不同，需按实际规则判断；若规则本身没有 `.`，本手法不成立。
- 关联：[[web-java-framework-shiro-spring-path-auth-bypass]] 与 [[web-java-framework-shiro-trailing-slash-rule-order-anon-bypass]] 是其他 Shiro 鉴权绕过路径（分号/编码/trim、尾斜杠）；本卡是正则匹配器语义缺陷。
- 边界：默认 AntPathMatcher 不使用 Java 正则，`.` 是普通字符，不受影响；Shiro 1.9.1 起 `Pattern.DOTALL` 修复；容器若拒绝控制字符则无法利用。

## 检测与防御

- 修复：升级 Shiro 至 1.9.1 或更高（`Pattern.compile(regex, Pattern.DOTALL)`）。
- 防御：优先使用 AntPathMatcher 的精确/前缀规则；必须用正则时确保开关 `DOTALL` 并在规则中显式排除控制字符；在网关/WAF 层拒绝 URL 解码后含 `\n`/`\r`/其他行终结符的路径。
- 检测：请求路径出现 `%0a`、`%0d`、`%c2%85`、`%e2%80%a8`、`%e2%80%a9` 等行终结符编码；同一受保护前缀带/不带换行编码时响应差异；Shiro 正则规则匹配失败但 Spring 仍路由到 Controller 的日志。
