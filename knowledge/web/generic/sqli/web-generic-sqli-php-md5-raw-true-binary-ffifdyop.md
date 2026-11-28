---
id: web-generic-sqli-php-md5-raw-true-binary-ffifdyop
title: PHP md5($str,true) 原始二进制摘要拼进 SQL：ffifdyop 的摘要含 'or' 造成登录绕过
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-php-md5-raw-binary
aliases:
- md5 二进制注入
- md5 raw 注入
- md5(str,true) 注入
- ffifdyop
- md5 加密后 SQL 注入
tags:
- sqli
- php
- md5
- binary
- login-bypass
- hash
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:35:52+08:00'
  notes: 已对照原文核对：源码拼接 md5($_GET['pwd'],true)、ffifdyop 摘要字节 27 6f 72 27 36... 的 'or' 闭合、原文 payload ?userid=1&pwd=ffifdyop 与获 flag 结果均一致；已修正原文卡中按 AND/OR 优先级应为 WHERE 恒真返回全表的表述。未复现实测。
---

## 一句话结论

当 PHP 用 `md5($_GET['pwd'], true)` 取 16 字节原始二进制摘要并直接拼进 SQL 字符串字面量时，攻击者提交口令 `ffifdyop`，其原始摘要是字节 `27 6f 72 27 36 ...`（即 `'or'6...`），SQL 被改写成 `password=''or'6...'` 而恒真，任意口令即可登录或越过条件查询。

## 原理

- `md5($str)` 默认返回 32 位十六进制；第二个参数为 `true` 时返回 16 字节的原始二进制摘要，其中可能出现单引号、反斜杠、NUL 等 SQL 特殊字节。
- 典型拼接：`select * from user where userid=".intval($_GET['userid'])." and password='".md5($_GET['pwd'], true)."'"`。userid 被 `intval` 转数字是安全的，但 password 位置把二进制摘要放进了单引号字面量。
- `md5('ffifdyop')` 恰好是 `276f722736c95d99e921722cf9ed621c`，原始字节为 `27 6f 72 27 36 c9 5d 99 e9 21 72 2c f9 ed 62 1c`：
  - 第 1 字节 `0x27` 是单引号，立即闭合了应用打开的空字符串 `password=''`；
  - 接着 `6f 72` 是 `or`；
  - 第 4 字节 `0x27` 再开启一个新字符串，直到应用自己追加的收尾单引号；
  - 因此语句变成 `password='' or '6É]...íb'`。MySQL 在布尔/数值上下文把以数字开头的非空字符串 `'6...'` 当作真值，`OR` 恒真。
- 摘要剩余字节中没有 `0x27` 与 `0x5c`，不会再次破坏引号结构，也不会被转义函数改写，这是 `ffifdyop` 能稳定利用的原因。
- 关键点：恶意内容只存在于服务端哈希之后，请求里只有无害字符串 `ffifdyop`，所以基于输入关键字的 WAF/正则过滤完全看不到 SQL 元字符，只有在源码里看到 `md5($x, true)` 拼 SQL 才能发现。
- 布尔优先级细节：`AND` 先于 `OR` 结合，`userid=1 AND password=''` 整体为假，但 `OR` 右侧的真值串让整个 `WHERE` 恒成立，查询返回全表；登录逻辑按结果集判定（通常取首行），因此本例靶场成功登录。

## 触发条件

- 后端语言 PHP，源码把 `md5(用户输入, true)` 的结果直接拼进 SQL 字符串字面量（常见于老式登录/鉴权代码）。
- 输入经过哈希后才进入 SQL，前置过滤只作用于原文。
- 数据库为 MySQL（本例依赖 `'' or '6...'` 的真值语义；其他数据库需另行寻找可用摘要）。
- 查询结果被用于登录判断或数据回显。

## 利用步骤

1. 审计或抓包确认 `password` 参数在服务端被 `md5(..., true)` 处理后再拼接 SQL（响应报错、源码泄露或白盒审计均可）。
2. 提交 `pwd=ffifdyop`，userid 填一个存在的用户（如管理员的数字 ID），口令字段消失在恒真条件里。
3. 观察返回：登录成功、返回该用户资料或设置会话 Cookie，说明绕过成立。
4. 若需要其他条件（如 `and status=1`），把恒真表达式放在用户 ID 之后即可保持其成立。
5. 需要进一步取数时，可在 `userid` 等其它可控且未参数化的位置继续测试（本技巧只解决 password 处闭合）。

## PoC

```http
GET /code1/login.php?userid=1&pwd=ffifdyop HTTP/1.1
Host: target.example.com
```

拼接后的 SQL（示意）：

```sql
select * from user where userid=1 and password=''or'6É]™é!r,ùíb'
```

其中 `'6É]™é!r,ùíb'` 是 `md5('ffifdyop', true)` 的原始字节被当作字符串显示的结果；`AND` 优先级高于 `OR`：`userid=1 AND password=''` 为假，但 `OR '6...'` 为真，整个条件恒成立，查询返回全表，登录逻辑据此判定通过。

原文实测：`?userid=1&pwd=ffifdyop` 获得 Flag，证明该关卡的 `md5($_GET['pwd'], true)` 拼接可被此摘要绕过。

## 变体与关联

- 任意满足 `md5(x, true)` 含 `'or'` 或 `'||'` 等可闭合字节串的原文都能利用，`ffifdyop` 是公开的经典原像；也可自行离线搜索原像。
- 若代码为 `md5($pwd)`（十六进制）拼接，则引号不会出现，本技巧不成立，但可能落到「魔法哈希 0e 比较」等其他哈希误用场景。
- 关联：[[web-generic-sqli-login-username-comment-universal-password]]（用户名处注释符万能密码，注入点在用户名而非哈希输出）。
- 关联：宽字节/转义类注入解决的是「引号被转义」，本技巧解决的是「哈希产出物本身含引号」，二者可出现在同一登录接口的不同参数上。

## 检测与防御

- 检测：请求中出现 `ffifdyop` 或其它已知原像串；登录接口返回异常成功；源码审计搜索 `md5(` + `, true` / `,true` 与 SQL 拼接。
- 防御：所有 SQL 使用参数化/预编译；口令校验在应用层比较哈希（常量时间比较），不要把哈希结果拼回 SQL。
- 防御：若必须写入库，先转十六进制或 Base64 再拼接，并对输入做类型与长度限制；错误页不回显 SQL。
- 说明：输入侧关键字过滤对本案无效，因为 SQL 元字符在服务端哈希后才产生。
