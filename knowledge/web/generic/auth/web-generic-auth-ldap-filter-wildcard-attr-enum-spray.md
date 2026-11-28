---
id: web-generic-auth-ldap-filter-wildcard-attr-enum-spray
title: Web LDAP 认证注入：filter 通配符绕过登录、attr 参数任意属性枚举与域外密码喷洒
type: scenario
domain: web
path: web/generic/auth
technique: ldap-filter-wildcard-attr-enumeration-spray
aliases:
- LDAP 注入
- LDAP 通配符登录绕过
- LDAP filter 注入
- attr 参数属性枚举
- userAccountControl 账户状态
- 域外 LDAP 密码喷洒
- Invoke-DomainPasswordSprayOutsideTheDomain
tags:
- ldap
- injection
- auth-bypass
- enumeration
- password-spray
- active-directory
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V722
  verified_at: '2026-11-14T03:11:43+08:00'
  notes: 已对照原文与图04-10核对：readme默认口令、phpinfo LDAP Support enabled/OpenLDAP、POST /ldap.php username=*&attr=homephone、attr=useraccountcontrol 的 514/66048 表格、830账户喷洒命中 dashe/WEISHENG_NIUBI 等、lockoutThreshold=0 均与截图一致。说明：原文登录接口仅提交 username 与 attr、无口令字段，* 实为查询 filter 通配符触发全量用户枚举，登录绕过为原文表述，已在原理中保留；未复现靶场。原文未给受影响版本，未设affected_versions；frontmatter无sources/source_url。
---

## 一句话结论

Web 应用把用户输入直接拼进 LDAP filter 时，在账号输入 `*` 通配符即可匹配任意用户绕过登录；同一应用若把查询字段名（如 attr=homephone）直接作为 LDAP 属性名拼进查询，可改为 `useraccountcontrol` 等任意属性枚举账户状态（514=禁用、66048=正常且密码永不过期），筛出可登录账户后用目录泄露的默认口令做域外 LDAP 密码喷洒，命中域用户凭据。

## 原理

- **LDAP filter 通配符**：LDAP 搜索过滤器（如 `(&(sAMAccountName=<input>)(objectClass=user))`）中 `*` 是通配符，`sAMAccountName=*` 匹配所有用户；应用若不转义 `*`、`(`、`)` 等特殊字符，登录校验会因匹配到任意账户而通过。注入字符还包括 `)(`、`(|(a=*))` 等可改变 filter 逻辑。
- **attr 参数任意属性枚举**：应用的员工查询功能把「手机号/邮箱」的展示字段以参数形式（`attr=homephone`）拼进 LDAP 属性列表；未做属性白名单时，可把 attr 改为目录中的任意属性名（如 `useraccountcontrol`、`userprincipalname`），返回表格即泄露该属性值。属性名直接来自用户输入是典型的 LDAP 查询构造缺陷。
- **userAccountControl 位值分析**：该属性是位掩码组合——512（NORMAL_ACCOUNT，正常）、514=512+2（ACCOUNTDISABLE，禁用）、65536（DONT_EXPIRE_PASSWORD，密码永不过期）、66048=65536+512（正常且密码永不过期）。筛选 66048 的账号即得到「可登录且密码不过期」的高价值喷洒目标。
- **域外 LDAP 密码喷洒**：拿到用户列表与目录/说明文件中泄露的默认口令后，对 LDAP 389 做绑定验证（如 Invoke-DomainPasswordSprayOutsideTheDomain，每个账户用同一口令尝试一次），不依赖 SMB/WinRM；域策略 lockoutThreshold=0 时不会锁定。命中账户即获得域内初始凭据。
- **为什么成立**：PHP 的 ldap_search/ldap_bind 不做任何转义，开发者常直接把 `$_POST` 值拼接进 filter 与属性列表；LDAP 服务对匿名/低权查询的属性可见性由 ACL 决定，普通用户属性（含 useraccountcontrol）通常对认证用户可读。

## 触发条件

- Web 应用使用 LDAP（如 PHP ldap 扩展、OpenLDAP 后端）做域账户认证或员工查询，且输入未转义直接拼接。
- 攻击者可访问登录/查询接口；phpinfo 或目录扫描可确认 LDAP 支持与后端类型。
- 域策略未锁定或阈值高（lockoutThreshold=0），允许对多账户单次口令喷洒。
- 存在泄露的默认口令（readme、描述属性、邮件等），且部分账户未改初始密码。

## 利用步骤

1. 识别验证方式：页面提示域账户；目录扫描发现 phpinfo/readme，phpinfo 中 LDAP Support enabled 确认 LDAP 后端。
2. 登录框输入 `*` 尝试认证绕过；成功后页面返回用户列表（或直接进入查询界面）。
3. 抓登录/查询请求，确认参数结构（如 `POST /ldap.php` `username=*&attr=homephone`）。
4. 把 attr 改为 `useraccountcontrol` 查询，按位值筛选可登录账户（514 禁用、66048 正常）；也可枚举 `userprincipalname`、`description` 等属性。
5. 结合 readme/描述中的默认口令，用喷洒工具对用户列表做 LDAP 认证喷洒（一个口令打所有账户）。
6. 命中账号后验证 LDAP/SMB/WinRM 登录，进入后续域内利用。

## PoC

```http
# 登录绕过：账号填通配符
POST /ldap.php HTTP/1.1
Host: 10.0.0.177
Content-Type: application/x-www-form-urlencoded

username=*&attr=homephone
```

```text
# attr 改为 useraccountcontrol 后返回（节选）
281  weishen        66048
282  ALLYSON_RANDOLPH  514
285  weishentql     66048
289  dashenb       66048
```

```powershell
# 域外 LDAP 密码喷洒（830 账户，单口令）
Set-ExecutionPolicy Bypass
Import-Module .\ldap_password.ps1
Invoke-DomainPasswordSprayOutsideTheDomain -Domain "10.0.0.10/DC=ds,DC=local" -UserList .\user.txt -Password p@ssw0rd -Verbose
# [*] SUCCESS! User:dashe Password:p@ssw0rd
```

说明：原文在 How2UseLdap 靶场实测通配符登录、useraccountcontrol 筛选与 830 账户喷洒命中 dashe 等；PoC 未在本机执行。

## 变体与关联

- 变体：filter 注入用 `)(|(sAMAccountName=*))` 改变逻辑；盲注可用 `*`、`)(cn=admin*` 等按返回差异逐字符提取。
- 变体：attr 参数也可枚举 `description`（常见默认口令）、`memberOf`（组关系）、`servicePrincipalName`（Kerberoasting 目标）等，一次查询扩大情报面。
- 关联：域内后续利用见 [[pentest-ad-rbcd-msds-creatorsid-same-domain-user-multi-join]]、[[pentest-ad-rbcd-computer-genericwrite-addcomputer-getst-psexec]]；目录属性泄露默认口令的同类思路见 [[pentest-initial-access-ad-ldap-description-default-password-spray]]；匿名 LDAP 枚举见 [[pentest-ad-anonymous-ldap-domain-object-recon]]。
- 边界：LDAP 输入做了转义/白名单、应用改用 Kerberos 认证、属性 ACL 限制、lockoutThreshold 严格、默认口令已轮换时失效。

## 检测与防御

- 检测：登录/查询参数出现 `*`、`)(`、`(|`、`objectClass=` 等 LDAP filter 特征；php-error/apache 日志中的 ldap_search warning；同一来源对多账户各尝试一次绑定（4776/4625 每账户一次、来源固定）。
- 检测：应用查询属性名突变（attr=useraccountcontrol 等非常规显示字段）；LDAP 查询返回全量用户列表。
- 防御：对 LDAP filter 特殊字符做转义（`\2a`、`\28`、`\29`、`\5c`），或改用参数化的 LDAP 库 API；属性名白名单映射（只允许 homePhone/userprincipalname 等）；登录使用 bind 校验而非 filter 匹配；禁止在说明/描述中存放默认口令；设置账户锁定阈值与喷洒监控。
