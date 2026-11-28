---
id: web-java-framework-shiro-ldap-empty-credentials-bypass
title: Shiro JndiLdapContextFactory 未校验空凭据：LDAP 未认证绑定以空用户名/空密码绕过登录（CVE-2014-0074）
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-ldap-empty-credentials-unauthenticated-bind-bypass
aliases:
- CVE-2014-0074
- SHIRO-460
- Shiro LDAP 空密码绕过
- LDAP unauthenticated bind
- 未认证绑定绕过
- JndiLdapContextFactory
tags:
- java
- shiro
- ldap
- auth-bypass
- empty-credentials
- unauthenticated-bind
- cve
cve:
- CVE-2014-0074
affected_versions: Shiro 1.x < 1.2.3（原文明确）
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:52:10+08:00'
  notes: 已对照原文与图 4/5 核对：版本 shiro 1.x<1.2.3 与原文一致，affected_versions 已设置；修复代码已按补丁图修正为“仅当 principal 非空时校验 credentials 非空（null/空 byte[]/char[]/空白字符串抛 AuthenticationException）”，原文补丁并非对空 principal 直接抛错。原文无 HTTP PoC/靶场，卡片 PoC 为按 CVE 描述构造并标注 medium，边界中已注明。dedup 候选为 RememberMe/padding oracle 等其他链，保留。PoC 未复跑。
---

## 一句话结论

Shiro 的 `JndiLdapContextFactory` 在向 LDAP 服务器做 simple bind 前不校验凭据是否为空；当 LDAP 服务器允许「未认证绑定」（unauthenticated bind，空密码以匿名身份 bind 成功）时，攻击者提交空密码（或空用户名）即可让 bind 返回成功，Shiro 把这次 bind 当作认证通过并建立登录会话，从而绕过登录（CVE-2014-0074 / SHIRO-460，影响 Shiro 1.x < 1.2.3）。

## 原理

- **Shiro LDAP 认证链路**：`LdapRealm` 通过 `JndiLdapContextFactory#getLdapContext(principal, credentials)` 构造环境并 `new InitialLdapContext(env, null)`，由 LDAP 服务器执行 simple bind。bind 成功即代表主体认证成功，Shiro 随后把用户放入已认证 Subject。
- **LDAP 未认证绑定语义**：RFC 4513 允许客户端以「DN + 空密码」执行 simple bind，服务器可将其视为匿名（unauthenticated）绑定并返回成功；部分目录服务默认允许该行为。攻击者并不知道真实密码，但空密码同样能拿到 bind success。
- **Shiro 的缺陷**：受影响版本把空密码/空用户名原样传给 `InitialLdapContext`，没有检查凭据是否为空，也没有区分「匿名 bind 成功」与「真实用户认证成功」；bind 成功就被当作登录成功。修复提交 `f988846` 增加了 `validateAuthenticationInfo(env)`：在 simple authentication 且 **principal 非空** 时，若 credentials 为 null、空 `byte[]`、空 `char[]` 或空白字符串，则抛出 `AuthenticationException("LDAP Simple authentication requires both a principal and credentials.")`（补丁注释为 only validate credentials if we have a non-empty principal；空 principal 的匿名绑定仍取决于 LDAP 服务端策略）。
- **为什么可利用**：攻击者只需在登录请求中提交空密码（或空用户名），无需知道任何账号口令；是否成功取决于目标 LDAP 服务是否允许未认证绑定（AD、OpenLDAP 等按配置/版本不同）。
- **与路径绕过的区别**：这是认证环节的缺陷（登录成功），不是鉴权规则被路径变体绕过；成功后获得的是应用内对应账号的已认证会话。

## 触发条件

- Shiro 1.x < 1.2.3，且应用使用 Shiro 的 LDAP Realm（`LdapRealm`/`JndiLdapContextFactory`）对接 LDAP 服务器做登录认证。
- LDAP 服务器允许未认证绑定（空密码 simple bind 返回成功）或对空用户名有匿名映射。
- 登录接口把用户提交的用户名/密码原样交给 Shiro（无前置非空校验），且没有额外的二次认证/MFA。
- 目标对登录失败与匿名 bind 成功的行为可区分（前者抛异常，后者建立 Subject）。

## 利用步骤

1. 确认目标使用 Shiro LDAP 认证（登录页、LDAP 相关错误信息、Shiro 特征）。
2. 准备一个存在的用户名（或空用户名，视应用表单校验），密码留空。
3. 提交登录请求：`username=<存在的账号>&password=`（或用户名密码都为空，直到通过表单非空校验）。
4. 若 LDAP 服务器允许未认证绑定，bind 成功，Shiro 建立已认证会话，返回受保护页面/跳转。
5. 若空密码被应用前端/后端非空校验拦截，尝试空格、空字节或其他等价空值（按 Servlet/框架处理），或用空用户名触发匿名 bind。

## PoC

登录请求形态（以表单登录为例，文章未给出具体 PoC，以下为按 CVE 描述的最小形态）：

```http
POST /login HTTP/1.1
Host: target:8080
Content-Type: application/x-www-form-urlencoded

username=admin&password=
```

或：

```http
username=&password=&submit=Login
```

判定：正常错误口令应返回「用户名或密码错误」，空密码若直接跳转/返回受保护页面，则 bind 被当作成功。

修复前的关键调用（受影响版本）与修复后校验（文章补丁图）：

```java
// 受影响：直接创建 InitialLdapContext，空凭据不拦截
LdapContext ctx = new InitialLdapContext(env, null);

// 1.2.3 修复：principal 非空时校验 credentials 非空
private void validateAuthenticationInfo(Hashtable<String, Object> env) {
    if (SIMPLE_AUTHENTICATION_MECHANISM_NAME.equals(env.get(Context.SECURITY_AUTHENTICATION))) {
        // only validate credentials if we have a non-empty principal
        if (env.get(Context.SECURITY_PRINCIPAL) != null
                && StringUtils.hasText(String.valueOf(env.get(Context.SECURITY_PRINCIPAL)))) {
            Object credentials = env.get(Context.SECURITY_CREDENTIALS);
            if (credentials == null
                    || (credentials instanceof byte[] && ((byte[]) credentials).length <= 0)
                    || (credentials instanceof char[] && ((char[]) credentials).length <= 0)
                    || (String.class.isInstance(credentials) && !StringUtils.hasText(String.valueOf(credentials)))) {
                throw new AuthenticationException("LDAP Simple authentication requires both a principal and credentials.");
            }
        }
    }
}
```

## 变体与关联

- 变体：空用户名触发匿名 bind；空密码配合任意不存在/存在用户；若应用有前端非空校验，可尝试空格、空字符串数组等表现形式，按框架空值处理差异选择。
- 关联：[[web-generic-auth-ldap-filter-wildcard-attr-enum-spray]] 是 LDAP filter 通配注入枚举用户；本卡是 LDAP bind 语义导致的认证绕过，二者层次不同。
- 关联：[[web-java-framework-shiro-uri-contextpath-normalization-auth-bypass]]、[[web-java-framework-shiro-trailing-slash-rule-order-anon-bypass]] 等是鉴权阶段的路径绕过；本卡是认证阶段直接登录成功，可与后续鉴权绕过组合。
- 边界：LDAP 服务器若拒绝未认证绑定（返回 49 invalidCredentials），或应用在 Shiro 之前校验密码非空/长度/复杂度，本手法不成立；原文未给出可复现靶场与 HTTP PoC，具体表现需按目标 LDAP 配置验证。

## 检测与防御

- 修复：升级 Shiro 至 1.2.3 或更高（`validateAuthenticationInfo` 拒绝空 principal/credentials）。
- 防御：在业务登录接口对用户名/密码做非空与格式校验；LDAP 服务器禁用未认证绑定（如 OpenLDAP 的 `disallow bind_anon`、AD 的相关策略）；对 LDAP bind 结果区分匿名与真实用户。
- 检测：登录请求中密码为空/仅空白字符/空字节；LDAP 服务器日志出现 anonymous/unauthenticated bind 但应用记录为登录成功；同一账号异常登录来源。
- 响应：审计 LDAP Realm 配置与 Shiro 版本；对认证成功但 bind 为匿名的会话强制失效并告警。
