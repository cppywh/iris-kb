---
id: web-generic-auth-exact-uppercase-blacklist-normalized-lookup-bypass
title: 黑名单只拒绝原样大写账号 CTFSHOW，但查找前先 toUpperCase：用小写 ctfshow 绕过登录
type: scenario
domain: web
path: web/generic/auth
technique: login-blacklist-raw-value-normalized-compare-bypass
aliases:
- toUpperCase 登录绕过
- 大小写归一化绕过黑名单
- 禁止 CTFSHOW 却能 ctfshow 登录
- 精确比较与归一化比较不一致
- Node 登录大小写绕过
tags:
- nodejs
- javascript
- auth-bypass
- case-normalization
- logic-flaw
- blacklist-bypass
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V849
  verified_at: '2026-11-16T06:47:18+08:00'
  notes: 已对照 10257 原文 web334 源码逐字核对：findUser 中 name!=='CTFSHOW' && item.username===name.toUpperCase() && item.password===password，用户表仅 {username:'CTFSHOW',password:'123456'}；img 06 原样 CTFSHOW 登录失败，img 07 小写 ctfshow + 123456 登录成功返回 ctfshow(flag)，与卡片一致。原理（检查视图 vs 执行视图不一致）、触发条件、变体均成立；dedup 与 web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass（Unicode 无点 ı）及 web-generic-auth-unicode-casefold-login-upper-lower-conflict（ſ 折叠不闭合）为不同机制，与 nodejs-prototype-chain-login-bypass 亦不同，保留成立；report 中 duplicate 为自身已入库的自匹配，add 时 dedup 判定 new 合理；原文无组件版本，affected_versions 留空正确。未验证点：PoC 使用 JSON 请求体，原文为登录表单（表单编码等价亦成立；web334 的 body parser 类型原文未给出）。
---

## 一句话结论

当登录逻辑先用 `name !== 'CTFSHOW'` 精确拒绝某个账号名、随后却用 `item.username === name.toUpperCase()` 做大小写不敏感查找时，两个判断对同一输入使用了不同的归一化视图：提交小写 `ctfshow`（或任意非全大写变体）既能满足“不等于 CTFSHOW”的黑名单条件，又会在 `toUpperCase()` 后与存储的 `CTFSHOW` 相等，从而直接登录并拿到 flag。

## 原理

- 代码示例：`return name !== 'CTFSHOW' && item.username === name.toUpperCase() && item.password === password;`。第一个条件只与原始输入做严格不等比较，目的是禁止“CTFSHOW”这个账号（很可能为了防止直接使用已知默认凭据）。
- 第二个条件把用户输入统一转大写后再与用户表中的 `item.username`（`CTFSHOW`）比较。`'ctfshow'.toUpperCase() === 'CTFSHOW'` 为真，而 `'ctfshow' !== 'CTFSHOW'` 也为真，两个条件同时成立。
- 根因是“检查视图”与“执行视图”不一致：黑名单看的是原始字符串，业务查找看的是归一化后的字符串；只要存在一个非黑名单写法能归一化成黑名单值，黑名单就被绕过。
- 同理适用于 `toLowerCase`、`trim`、全角/半角转换、Unicode 归一化、URL 解码等任意“先校验后变换再使用”的顺序；密码字段若也做类似归一化，同样可用大小写或空白变体绕过。

## 触发条件

- 登录/查找逻辑包含“对原始输入做精确黑名单或精确不等判断”，之后又对同一输入做 `toUpperCase`/`toLowerCase`/`trim` 等变换再比较。
- 用户表或凭据表存储的是归一化后的账号名（如全大写）。
- 密码为已知/默认值（本例 `123456`），或密码校验同样存在归一化不一致。
- 黑名单只覆盖一种写法（如全大写），没有禁止所有可归一化变体。

## 利用步骤

1. 阅读登录源码，找出所有对用户输入的判断与变换，确认黑名单比较和业务比较使用的是否为同一形态。
2. 找出归一化函数（`toUpperCase()`），推导哪些输入变换后等于目标账号名。
3. 提交非黑名单写法（如全小写 `ctfshow`）与已知密码，观察是否登录成功。
4. 登录后访问返回 flag 的逻辑；若账户名还会写入 session/日志，注意变体写法在后续业务中可能再次被归一化。

## PoC

```javascript
// 目标逻辑
var findUser = function(name, password){
  return users.find(function(item){
    return name !== 'CTFSHOW' && item.username === name.toUpperCase() && item.password === password;
  });
};
// users = [{username: 'CTFSHOW', password: '123456'}]
```

```http
POST /login HTTP/1.1
Host: target
Content-Type: application/json

{"username":"ctfshow","password":"123456"}
```

响应返回登录成功与 flag。全大写 `CTFSHOW` 会被第一个条件拒绝，`Ctfshow`、`cTfShOw` 等非全大写写法同样可用。

## 变体与关联

- 变体：`trim()`、`toLowerCase()`、全角转半角、Unicode NFKC 归一化、多重 URL 解码都可能制造同类“检查视图 vs 执行视图”差异。
- 变体：黑名单若用 `includes`/正则查子串，而业务比较用完整归一化字符串，可结合 Unicode 同形字或编码绕过，参见 [[web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass]] 与 [[web-generic-auth-unicode-casefold-login-upper-lower-conflict]]。
- 关联：[[web-generic-auth-nodejs-prototype-chain-login-bypass]]（同为 Node 登录判断逻辑缺陷，但利用的是原型链继承键而非大小写归一化）。
- 边界：若黑名单在归一化之后执行、或业务比较直接使用原始输入与存储值严格相等，本绕过不成立。

## 检测与防御

- 防御：先归一化再统一校验，黑名单与业务比较必须使用同一个归一化后的值；不要一处看原始串、另一处看变换后的串。
- 防御：账号名使用固定规范（注册时即存储小写/大写唯一形态），登录时先规范化再查表，禁止绕过规范的变体。
- 检测：审计登录代码中同一参数被多次以不同形态比较的写法（`x !== 'A' && f(x) === 'A'`）；日志中同一账号出现不同大小写变体登录成功。
