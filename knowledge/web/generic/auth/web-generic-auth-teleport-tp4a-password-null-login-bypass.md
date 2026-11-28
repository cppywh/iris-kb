---
id: web-generic-auth-teleport-tp4a-password-null-login-bypass
title: Teleport 堡垒机（tp4a）登录绕过：JSON 密码字段传 null 使 Python None 跳过密码校验，任意已有账户直接登录
type: scenario
domain: web
path: web/generic/auth
technique: teleport-tp4a-password-null-login-bypass
aliases:
- Teleport 堡垒机登录绕过
- tp4a 任意用户登录
- password null 登录绕过
- JSON null 跳过密码校验
- Python None 密码绕过
- DoLoginHandler 空密码
tags:
- web
- auth
- logic
- null-bypass
- empty-value
- python
- tornado
- teleport
- bastion
- account-takeover
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V806
  verified_at: '2026-11-15T07:36:43+08:00'
  notes: 已对照原文图04-08核对：DoLoginHandler 取 args JSON→白名单 login_type→非密码类型置 password=None→<>\实体过用户名→user.login；login 内 password is not None 才校验，JSON null→Python None 跳过密码分支，机制成立。原文未给出登录成功截图（作者称绕过逻辑推断），PoC 未在本机执行；受影响版本仅分析环境3.5.6-rc6，未设versions。
---

## 一句话结论

Teleport 堡垒机（tp4a）的登录接口在 JSON 中对 `password` 取 `args['password']` 后直接传给 `user.login`，而后者用 `if password is not None:` 才执行密码比对；攻击者把 `password` 传成 JSON `null`（Python None），密码校验整段被跳过，只要用户名存在并通过验证码校验，即以该用户（含管理员）身份登录。

## 原理

- 入口为 Tornado 路由 `/auth/do-login` → `app.controller.auth.DoLoginHandler.post`：取 `args` 参数（默认 `None`），`json.loads` 后依次取 `type`、`captcha`、`username`、`password`、`oath`、`remember`。
- Handler 按 `login_type` 白名单校验：仅用户名+密码、用户名+密码+验证码、用户名+密码+OATH、用户名+OATH 四类放行；对非 OATH 类型把 `oath = None`，对非密码类型把 `password = None`。随后对登录用户名做 `<`/`>` 过滤（仅为防注入），再调用 `user.login(self, username, password=password, oath_code=oath)`。
- `app.model.user.login` 中先按用户名取用户信息，再分别判断：`if password is not None: ...` 才做密码校验，`if oath_code is not None: ...` 才做动态码校验。为支持“仅 OATH 登录”模式而设计的 `None` 跳过逻辑，没有区分“该登录类型要求密码但请求没给密码”的情况。
- 因此当 `login_type` 为密码+验证码（示例 `type=2`）时，攻击者提交 `password: null`：Handler 不会把它替换成有效密码，`login` 内密码分支被 `None` 跳过，验证码在 Handler 内按会话比对通过后，函数直接走到删除敏感字段并返回 `TPE_OK`，登录成功。
- 关键点在于 JSON `null` 被 Python 解析为 `None`，而非空字符串 `""`；空字符串会进入密码校验分支（比对失败），`null` 则绕过整段逻辑。这与 Java 侧把参数置空/缺省导致校验跳过的空值绕过同属一类输入语义差异问题。

## 触发条件

- 目标为使用该 Tornado 代码结构的 Teleport/tp4a 堡垒机版本（文章以 3.5.6-rc6 为分析环境，代码中该逻辑存在）。
- 攻击者能访问登录接口并能完成验证码校验（验证码绑定攻击者自己的会话，正常读取 `/auth/captcha` 后提交即可，不构成障碍）。
- 知道一个存在的用户名（默认管理员常为 admin，登录失败提示可枚举用户是否存在）。
- 登录类型需选择密码类登录（如 `type=2`），OATH 类不依赖本缺陷。

## 利用步骤

1. 访问登录页获取会话 Cookie，请求验证码接口取得验证码（或按前端逻辑识别当前验证码）。
2. 用已存在用户名构造登录 JSON，把 `password` 置为 `null`，携带与验证码一致的会话 Cookie 提交到 `/auth/do-login`（POST 的 `args` 参数为 JSON 字符串）。
3. 服务端 `user.login` 跳过密码校验，返回成功并下发登录态；随后访问后台功能验证权限（admin 可管理用户、资产与审计数据）。
4. 若用户不存在，会返回“用户不存在”类提示，可先枚举用户名再打。

## PoC

```http
POST /auth/do-login HTTP/1.1
Host: TARGET:7190
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest
Cookie: _sid=<与验证码绑定的会话>

args={"type":2,"username":"admin","password":null,"captcha":"<当前验证码>","oath":"","remember":false}
```

对照正常请求（密码必须正确才能登录）：

```json
{"type":2,"username":"admin","password":"admin","captcha":"xcj9","oath":"","remember":false}
```

把其中 `password` 改为 `null` 即可绕过。原文未复跑该请求的成功截图，但 Handler 与 `login` 代码路径明确；未在本机执行。

## 变体与关联

- 空值语义绕过是一类通用手法：JSON `null`/字段缺失/空数组在 Python、Java、PHP 中与空字符串、false 的处理各不相同，凡“字段非 None 才校验”的写法都可尝试用 `null` 跳过。
- 同类思路：[[web-generic-auth-sms-code-empty-field-arbitrary-register-login]]（验证码字段置空绕过校验）、[[web-generic-auth-login-phone-any-password]]（只校验手机号存在、不校验密码）。
- 该系统的登录处理器还会把 `<`/`>` 实体编码后写入系统日志并在后台展示，历史版本存在存储型 XSS 的修复差异，但原文未给出 XSS payload 与验证，本卡不收录。
- 同一产品的重置密码接口 `mode=2` 可在仅持有管理员权限时按 `id` 重置任意用户密码且不要旧密码；原文仅称“理论上可制作钓鱼链接”做 CSRF，未验证，本卡不收录。

## 检测与防御

- 检测：登录请求的 `password` 字段为 JSON `null`、缺失或非字符串类型；同一账号短时间内大量登录失败后突然成功；登录日志中出现密码为空的异常记录。
- 防御：服务端对登录类型与字段做联合校验——密码类登录类型必须提供字符串类型且非空的密码，`null`/缺省一律拒绝；不要把 `None` 当作“跳过校验”的信号，改用显式的“是否启用该认证方式”标志；校验用 `isinstance(password, str)` 并拒绝 `None`；登录失败与缺字段返回统一错误，避免用户枚举。
