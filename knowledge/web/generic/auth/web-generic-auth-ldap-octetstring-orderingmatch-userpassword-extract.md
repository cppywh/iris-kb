---
id: web-generic-auth-ldap-octetstring-orderingmatch-userpassword-extract
title: LDAP 注入进阶：用 octetStringOrderingMatch（2.5.13.18）逐字节比较 userPassword 字节串，布尔盲注提取 LDAP 密码哈希
type: scenario
domain: web
path: web/generic/auth
technique: ldap-octetstring-orderingmatch-userpassword-blind-extraction
aliases:
- LDAP 密码提取
- octetStringOrderingMatch
- 2.5.13.18
- userPassword 盲注
- LDAP Octet String 匹配
- LDAP 注入拿密码哈希
tags:
- ldap
- injection
- blind
- userpassword
- matching-rule
- octet-string
- credential-access
- hash
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V840
  verified_at: '2026-11-16T01:51:20+08:00'
  notes: 已对照原文与图01核对：octetStringOrderingMatch OID 2.5.13.18、extensibleMatch 写法 (userPassword:2.5.13.18:=\xx)、attr<assertion 为真与『首次为真断言值-1』的取字节规则均正确；octetStringMatch=2.5.13.17 亦正确；截图确认脚本从大量『不存在的用户』翻转为『账号密码错误』并输出 {SHA} 哈希。已修正两处：原文『OpenLDAP 接受连续 filter 的 AND 语义』为读者推断（原文登录伪代码是黑盒盲测得到），改为注明真实 filter 可能带外层结构、兼容性需实测；并加注原文逐字节示例 7b/4d 对应 {MD5} 前缀与截图 {SHA} 口径不一致。未验证点：未本地搭 LDAP 复跑；frontmatter 无 sources/source_url。
---

## 一句话结论

LDAP 登录/用户存在性判断把输入直接拼进 filter 时，除了用 `*` 通配符做用户名/手机号/邮箱的布尔枚举，还可以利用 LDAP 的 `octetStringOrderingMatch` 匹配规则（OID `2.5.13.18`）对 `userPassword` 这种 Octet String 属性做逐字节的大小比较：构造 `(cn=admin)(userPassword:2.5.13.18:=\<hex>)`，依据「密码错误（条件为真）」与「用户不存在（条件为假）」的差异逐字节推出哈希值，最终得到 `{SHA}`/`{SSHA}`/`{MD5}`/`{SMD5}` 等格式的口令哈希并离线破解。

## 原理

- **注入点与布尔 oracle**：典型代码 `ldap_search($ds,$dn,"(user=".$_GET['user'].")")` 只判断用户名是否存在，再用用户输入做 `ldap_bind()`；用户名不存在返回「用户不存在」，存在但口令错误返回「密码错误」。输入 `admin)(userPassword:<规则>:=<值>` 会把额外条件拼进 filter，并在原文目标上参与整体求值（原文登录逻辑为黑盒盲测推断，真实 filter 可能带外层 `&`/`|` 结构；相邻 filter 拼接是否被接受依服务器/libldap 实现而定，需实测），条件为真时走 bind 失败分支（密码错误），为假时查不到条目（用户不存在）——这就是一位布尔输出。
- **为什么 `*` 拿不到 userPassword**：RFC 4519 中 `userPassword` 的语法是 Octet String（字节序列）而非目录字符串，通配符 `*` 只适用于字符串匹配：`(userPassword=*)` 能匹配「属性存在」，但 `(userPassword=a*)` 不能做前缀匹配，所以常规 `(cn=admin)(userPassword=a*)` 全部失败。
- **octetStringOrderingMatch 的语义**：RFC 4517 4.2.28 定义该规则「当且仅当属性值在排序中位于断言值之前时返回 TRUE」，比较方式是逐 octet、从首字节到末字节、每字节内从最高位到最低位，首个不同 bit 决定顺序；前缀相同而长度不同时短串在前。即 `userPassword :2.5.13.18:= X` 为真等价于 `真实字节串 < X`。
- **逐字节提取方法**：LDAP filter 支持 `\xx` 十六进制转义单个字节。断言值取候选字节（或已知前缀+候选字节）：
  - 断言 `\7b` 返回用户不存在（真实值不 < 0x7b），断言 `\7c` 返回密码错误（真实值 < 0x7c）→ 第一个字节为 `0x7b`，即「让条件首次变真的断言值减 1」。
  - 已知前缀 `\7b` 后，断言 `\7b\4d` 假、`\7b\4e` 真 → 第二个字节为 `0x4d`，继续。
  - 由于比较是字节序，按 ASCII 顺序递增试探（或对 0x00-0xff 做二分）即可逐位还原整个属性值；原文脚本从 0 递增到首次为真后取 `-1`。
- **从字节串到口令**：得到的字节串通常是 `{哈希类型}base64(哈希[+盐])`。`{SHA}`/`{MD5}` 为无盐 SHA1/MD5 的 Base64；`{SSHA}`/`{SMD5}` 为哈希+盐的 Base64；Base64 解码后转十六进制即可交给 hashcat/john 等按格式离线破解。即使 ACL 只允许「搜索/比较」而不允许「读取属性」，matching rule 仍由服务端在比较层面求值，oracle 依然成立。
- **为什么成立**：LDAP 的 extensibleMatch 允许客户端指定服务器实现的匹配规则；`octetStringOrderingMatch` 本意用于排序比较，但它把「字节串大小关系」暴露成可观察的布尔结果，与用户名存在性判断叠加后即为任意 Octet String 属性的逐字节盲注。

## 触发条件

- Web 应用使用 LDAP/AD 做登录或用户名存在性检查，且把用户输入直接拼进 filter（未按 RFC 4515 转义 `\ * ( ) NUL`）。
- LDAP 服务端支持 `octetStringOrderingMatch`（OID 2.5.13.18，OpenLDAP 常见）且 `userPassword` 属性可被搜索/比较。
- 应用对「用户不存在」与「密码错误」返回不同结果（或状态码/时序可区分），且没有严格频率限制。
- 目标 LDAP 密码为 `{SHA}`/`{SSHA}`/`{MD5}`/`{SMD5}` 等可离线破解格式（新版本多为哈希；若存明文则直接得到明文）。

## 利用步骤

1. 用半括号或 `*` 判断注入点：`user=*` 若返回「密码错误/用户存在」而随机串返回「用户不存在」，说明 filter 可控且可做布尔盲注。
2. 先用通配符猜出目标用户名/手机号/邮箱（`(cn=a*)`、`(cn=admin)(mobile=13*)` 等，详见关联卡）。
3. 验证 `userPassword` 为 Octet String：`(cn=admin)(userPassword=a*)` 始终失败，而 `(cn=admin)(userPassword=*)` 成功（用户存在分支）。
4. 逐字节提取：从断言 `\00` 开始递增（或 0x00-0xff 二分），观察响应从「用户不存在」变为「密码错误」的临界值，真实字节 = 临界断言值 - 1；把已得字节作为前缀继续下一字节，直到拼出完整的 `{类型}base64` 串。
5. Base64 解码并转 hex，用 hashcat 对应模式（如 `{SHA}` 为 100、`{MD5}` 为 0、SSHA/SMD5 需按加盐格式处理）离线破解；原文示例最终得到形如 `{SHA}vj0j...` 的哈希。
6. 用破解出的口令尝试该 LDAP 绑定及其它 SSO/运维系统（口令复用）。

## PoC

构造的 filter 示例（注入参数为 `admin)(userPassword:2.5.13.18:=...`）：

```text
(cn=admin)(userPassword:2.5.13.18:=\7b)    # 用户不存在（假）
(cn=admin)(userPassword:2.5.13.18:=\7c)    # 密码错误（真）→ 第一字节 0x7b
(cn=admin)(userPassword:2.5.13.18:=\7b\4d) # 用户不存在（假）
(cn=admin)(userPassword:2.5.13.18:=\7b\4e) # 密码错误（真）→ 第二字节 0x4d
```

HTTP 形态（参数名按目标调整，注意 URL 编码 `\` 与括号）：

```http
POST /login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

user=admin%29%28userPassword%3A2.5.13.18%3A%3D%5C7c&pass=wrong
```

记录每次响应是「用户不存在」还是「密码错误」，按上述规则取字节；原文脚本最终输出 `{SHA}` 开头的口令哈希（截图可见多条「不存在的用户」与临界处「账号密码错误」）。

注：原文逐字节示例的字节值（首字节 `7b`、第二字节 `4d`）对应 `{MD5}` 一类前缀，而文末截图跑出的哈希以 `{SHA}` 开头——原文两处示例口径不一致（可能来自不同账号/批次），以实际脚本输出为准。

## 变体与关联

- **通配符属性枚举**：用户名/手机号/邮箱的猜测与 `attr` 任意属性枚举见 [[web-generic-auth-ldap-filter-wildcard-attr-enum-spray]]；本卡是其「Octet String 密码属性」深化。
- **userPassword 读取/破解**：如果能以管理账号直接读取目录，`{SHA}` 等哈希的破解与 SSO 复用见 [[pentest-lateral-movement-ldap-userpassword-hash-sso-credential-reuse]]；匿名目录下的自定义密码属性见 [[pentest-ad-anonymous-ldap-custom-legacy-password-attribute]]。
- 其它匹配规则：`octetStringMatch`（2.5.13.17）只在完全相等时为真，无法逐字节利用；具体可用规则取决于 LDAP 实现（OpenLDAP、AD 对 2.5.13.18 的支持需实测）。

## 检测与防御

- 按 RFC 4515 转义过滤器特殊字符：`\`→`\5c`、`*`→`\2a`、`(`→`\28`、`)`→`\29`、NUL→`\00`；PHP 可用 `ldap_escape($input, '', LDAP_ESCAPE_FILTER)`，不要手工 `str_replace` 漏字符。
- 使用参数化的目录查询构造方式（或白名单校验用户名格式），禁止把用户输入直接拼接进 filter/属性名。
- 统一登录失败提示（用户不存在与密码错误返回同一文案/时序），对登录接口限速与告警；监控 filter 中出现 `:2.5.13.18:=`、`:=`、大量 `\xx` 转义的请求。
- 最小权限：Web 绑定账号不要有 `userPassword` 读取/比较权限；敏感属性加入 ACL；密码使用不可逆强哈希并禁止匿名/低权查询。
- 若无需排序匹配，可在目录服务层限制/禁用不必要的 matching rule（视产品能力），降低 oracle 面。
