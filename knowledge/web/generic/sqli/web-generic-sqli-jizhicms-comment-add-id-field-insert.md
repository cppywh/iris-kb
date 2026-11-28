---
id: web-generic-sqli-jizhicms-comment-add-id-field-insert
title: 极致CMS 留言评论 INSERT 注入：add() 只按表字段白名单保留键名，frparam() 无参返回原始数据使 id 未转义进 SQL
type: scenario
domain: web
path: web/generic/sqli
technique: jizhicms-comment-add-id-field-insert-sqli
aliases:
- 极致CMS 留言注入
- comment add INSERT 注入
- jz_comment 注入
- 字段白名单绕过
tags:
- php
- jizhicms
- sqli
- insert
- cms-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V845
  verified_at: '2026-11-16T05:07:05+08:00'
  notes: 已对照原文代码截图核对：CommentController 先 $w=$this->frparam() 取原始数组，仅对 tid/aid/zid/pid/body/likes 逐个 frparam 覆盖、userid 取 session、id 未覆盖（img59）；Model::add 前 __prepera_format 按表字段白名单重建数组（img53），id 为 jz_comment 合法字段故保留；frparam($str=null) 返回原始 $_data（img56）。原文 PoC 与卡片一致（POST /comment/index.html，id=2313','1','0','0','0','123123','1637579899','2','0','1','0');select sleep(5)#;，img60 响应 5048ms 佐证时间盲注成功）。affected_versions 未设置（原文无受影响区间）。dedup 复核：唯一 duplicate 为自身 self-match，lmxcms INSERT 卡（0.902）为不同 CMS/不同参数，非同一链。未验证点：堆叠注入后续利用文章未展开。
---

## 一句话结论

极致CMS 留言控制器先把 `$w = $this->frparam()`（无参时原样返回整个请求数组）拿到的数据，只对 `tid/aid/zid/pid/body` 等指定键重新走 `frparam()` 过滤，然后 `M('comment')->add($w)`；模型 `add()` 前的 `__prepera_format` 仅用「表字段名白名单」删键、不转义值，而 `id` 恰好是 `jz_comment` 表的合法字段，于是外部传入的 `id` 原样拼进 INSERT 语句造成前台 SQL 注入。

## 原理

- **frparam() 无参的语义**：控制器基类 `frparam($str=null,...)` 在 `$str===null` 时 `return $this->_data`，即返回路由传入的原始请求数组，不经过 `format_param` 的 `addslashes`/`htmlspecialchars`/SafeFilter。业务里先取全量 `$w` 再逐个字段 `frparam('tid',...)` 覆盖，没被覆盖的键就保留原始值。
- **模型 add() 的白名单只删键不转义**：`Model::add($row)` 先调用 `__prepera_format($row)`：用 `getTable($table)` 取表结构，把 `$row` 中「不是表字段」的键丢弃（`$newcol[$field] = $rows[$field]` 只保留匹配字段）。它假设「剩下的都是内部生成/已转义值」，因此后续直接拼 SQL。白名单里包含主键 `id`，攻击者传入 `id` 就会通过筛选。
- **留言业务未覆盖 id**：`CommentController::index()` 中 `$w` 的 `tid/aid/zid/pid/body/likes` 都被 `frparam` 重新赋值，但 `id` 没有；`userid` 被 session 值覆盖。`id` 是自增主键，业务上不会从请求取，但正是这个「合法但未处理」的字段成了注入位。
- **INSERT 注入形态**：`add()` 用 `$w` 的键值拼 `INSERT INTO jz_comment (id, tid, ...) VALUES (...)`，`id` 值中的单引号闭合当前值后即可追加 `);select sleep(5)#` 完成布尔/时间盲注或堆叠语句（取决于 PDO 驱动与配置）。
- **登录前置**：该控制器继承的会员 CommonController 在构造/调用时检查 `isset($_SESSION['member'])` 判定登录，未登录需先绕过（见关联的验证码 session 键名卡）。

## 触发条件

- 目标为极致CMS（`jz_` 前缀，留言模块 `comment` 表），留言功能开启。
- 攻击者具备前台会员登录态（或已用验证码 session 键名技巧伪造 `member` 键）。
- `id` 值需唯一（自增主键不允许重复），每次注入要更换 id 值。
- PDO 未禁用多语句（时间盲注用子查询形式最稳）。

## 利用步骤

1. 登录前台会员（或构造 `$_SESSION['member']` 伪造登录态）。
2. 向 `/comment/index.html` POST 留言参数，在 `id` 参数中注入：先闭合原 INSERT 的括号与值列表，再追加 `select sleep(5)` 等。
3. 观察响应时间/内容差异确认注入；也可用报错注入提取数据。
4. 进一步可 INSERT 进管理员表或在同库内做数据外带（文章未展开后续，仅给出注入 PoC）。

## PoC

```http
POST /comment/index.html HTTP/1.1
Host: target
Cookie: PHPSESSID=<已登录会员会话>
Content-Type: application/x-www-form-urlencoded
Content-Length: 116

go=1&body=123123&tid=1&zid=0&pid=0&id=2313','1','0','0','0','123123','1637579899','2','0','1','0');select sleep(5)#;
```

注意：`id` 为主键，`2313` 每次需更换；`go=1` 触发提交逻辑。

## 变体与关联

- 与 FrPHP 路由方法实参注入卡的区别：本卡走留言业务 + 模型白名单（INSERT），后者走控制器形参（SELECT）；两者哨兵参数不同。
- 与通用「字段白名单只删键不转义」类 INSERT 注入同源：审计模型层时，凡 `add/update` 前只用表结构过滤键名、又允许主键/非业务键进入请求数组的，都可能形成注入。

## 检测与防御

- 修复：`add()` 前对所有值做参数化绑定或强制 `addslashes`；主键字段禁止从请求数组进入；留言业务显式 unset 非业务字段。
- 检测：WAF 对 `id` 等主键参数中的引号、`sleep(`、`select` 关键字告警；数据库审计关注 INSERT 语句异常堆叠。

## 局限与不确定性

- 原文 PoC 为时间盲注请求，实际回显/堆叠能力取决于数据库驱动；文章未给出数据提取结果与后续提权步骤。
