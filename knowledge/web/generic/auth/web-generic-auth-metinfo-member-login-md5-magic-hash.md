---
id: web-generic-auth-metinfo-member-login-md5-magic-hash
title: MetInfo 7.5.0 会员登录 md5 弱比较：注册 QLTHNDT 后用 PJNPDWY 登录，两个 0e 魔术哈希在 == 下互相通过
type: scenario
domain: web
path: web/generic/auth
technique: metinfo-member-login-md5-magic-hash-loose-compare
aliases:
- MetInfo 会员登录绕过
- md5 0e 弱比较
- QLTHNDT PJNPDWY
- login_by_password
- 魔术哈希登录
tags:
- php
- cms
- metinfo
- magic-hash
- type-juggling
- loose-comparison
- md5
- auth-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:09:30+08:00'
  notes: 已对照原文与图核对：图12-14 dologin→login→login_by_password，md5(password) 与库中哈希用 ==（另有 md5(md5(db)) == password && type=='md5' 备用分支）；图15 注册 QLTHNDT、图16 登录 PJNPDWY（裁剪放大确认非 PINPDWY）。本地校验 md5：QLTHNDT=0e405967825401955372549139051580、PJNPDWY=0e291529052894702774557631701704，均为 0e+30位数字，== 判等成立（PINPDWY 则非魔术哈希，worker 纠正确）。原文 7.5.0 仅测试环境版本，未设 affected_versions；dedup 与既有双凭证/0e token 卡非同链；dup-scan 无本卡 pair。未执行 PoC。
---

## 一句话结论

MetInfo 会员登录的 `login_by_password` 把输入密码做 `md5()` 后与数据库里的 `$user['password']` 用 `==` 比较；当账号密码的 md5 是 `0e` 开头、后续全数字的魔术哈希时，任何另一个 0e 魔术哈希密码都能与它判等。原文注册密码 QLTHNDT（md5 0e 开头）后再用 PJNPDWY（另一个 0e 开头）成功登录同一账号。

## 原理

- **代码链**：会员登录 `login()` 把 `username/password` 传入 `$this->userclass->login_by_password()`；`app/system/include/class/user.class.php` 的 `login_by_password` 先用 `get_user_by_username($username)` 取用户记录，再 `$password = md5($password)`，然后判断 `$user && ($user['password'] == $password)`（原文代码中还有 `md5(md5($user['password'])) == $password && $type == 'md5'` 的备用分支）。
- **弱比较**：PHP 的 `==` 在两个字符串都是「数字字符串」时按数值比较。`0e` 开头的纯十六进制串会被解析成 `0 × 10^n = 0`，因此 `"0e405967825401955372549139051580" == "0e291529052894702774557631701704"` 为真。`QLTHNDT` 的 md5 与 `PJNPDWY` 的 md5 都属于此类 0e 魔术哈希，所以输入 PJNPDWY 计算出的 md5 与库中 QLTHNDT 的 md5 判等。
- **利用前提与影响**：攻击者需要目标账号的密码哈希本身是 0e 魔术哈希。原文先用 QLTHNDT 注册自己的账号，再用 PJNPDWY 登录演示；实战中若某会员/管理员恰好使用魔术哈希密码，则可绕过其原密码登录。由于需要预置/已知一个魔术哈希账号，单独看危害有限，但与撞库、社工或默认口令组合时可扩大。
- **为什么不是严格比较**：`==` 触发类型转换，`===` 则比较原始字符串，两个不同哈希不会相等；修复即改为 `hash_equals`。

## 触发条件

- 目标运行 MetInfo 会员模块（原文 MetInfo 7.5.0）。
- 目标账号在数据库中的密码字段是 md5 后的 0e 魔术哈希（用户自己设置或历史数据）。
- 会员登录接口可访问，且未叠加 PIN 码/验证码等额外校验（原文环境登录页无验证码）。

## 利用步骤

1. 确认目标为 MetInfo 会员登录接口，密码字段按 md5 存储并松比较。
2. 若可注册：用 QLTHNDT（或其它 0e 魔术哈希明文）注册账号 abab，使库中 `password` 为 0e 开头哈希。
3. 退出后用同一用户名、密码 PJNPDWY（另一个 0e 魔术哈希明文）登录；`md5(PJNPDWY)` 与库中哈希在 `==` 下均为 0，登录成功。
4. 若要接管既有账号，需先确认其密码哈希属于 0e 魔术哈希，再任选一个魔术哈希明文登录。

## PoC

```text
注册：用户名 abab，密码 QLTHNDT
登录：用户名 abab，密码 PJNPDWY
结果：登录成功（PHP == 把两个 0e 开头 md5 都当作 0）
```

```php
// 关键比较
$password = md5($password);
if ($user && ($user['password'] == $password)) { /* 登录通过 */ }
```

## 变体与关联

- 只要账号密码哈希为 0e 魔术哈希，可用任意其他 0e 魔术哈希明文登录；常见明文对包括 QLTHNDT/PJNPDWY、240610708/QNKCDZO 等。
- 同一类弱比较的其他形态：[[web-generic-auth-php-md5-magic-hash-pair-double-verify]]（两次输入不同但 md5 相等）、[[web-generic-auth-php-loose-comparison-token-0e-bypass]]（token 字段存 0e 串）、[[web-generic-auth-php-md5-loose-comparison-error-code]]（哈希与错误码整数松比较）、[[web-generic-auth-php-md5-array-strict-comparison-bypass]]（数组绕过）。
- 与同一 CMS 的后台注入卡可组合：拿到管理员哈希后先判断是否为 0e 魔术哈希，再尝试会员登录或后台登录。

## 检测与防御

- **修复**：密码比较改为 `hash_equals($user['password'], md5($password))` 或直接 `password_verify()` + 现代哈希；禁止 `==` 比较哈希/令牌。
- **加固**：注册时拒绝已知魔术哈希明文或强制复杂度；会员登录加验证码/风控；数据库中的历史 md5 密码迁移到 password_hash。
- **检测**：登录日志中出现同一账号短时间内更换密码明文、但输入 md5 与库中哈希不同却成功的事件；关注已知 0e 魔术哈希明文的登录尝试。
