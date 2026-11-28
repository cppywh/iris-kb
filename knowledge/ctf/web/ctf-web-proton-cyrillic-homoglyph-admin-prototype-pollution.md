---
id: ctf-web-proton-cyrillic-homoglyph-admin-prototype-pollution
title: HackIM 2019 Proton：西里尔同形字 admin 判断 + merge 原型污染满足全局对象属性取 flag
type: scenario
domain: ctf
path: ctf/web
technique: proton-cyrillic-homoglyph-admin-prototype-pollution
aliases:
- HackIM Nullcon 2019 Proton
- Proton 原型链污染
- 西里尔同形字 admin
- admin.аdmin
- merge 污染全局对象判断
- 同形字属性名原型污染
tags:
- ctf
- nodejs
- express
- prototype-pollution
- merge
- unicode
- homoglyph
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V781
  verified_at: '2026-11-14T20:34:38+08:00'
  notes: 已对照原文与全部61张截图核对：码点实测 var аdmin / admin.аdmin 首字符均为U+0430（西里尔а），正文内联payload为拉丁admin（U+0061）且缺右括号，卡片按代码块U+0430构造并注明落差，如实；image 20显示编辑器高亮该同形字。修正卡片第5步及边界中不成立的constructor.prototype绕过说法（本实现isObject要求obj.constructor===Object，Object函数不满足，无法递归进原型）；未在目标环境复跑
---

## 一句话结论

HackIM Nullcon CTF 2019 的 Proton 用自写 `merge`/`clone` 递归合并 `/signup` 的用户 JSON，`{"__proto__":{...}}` 可把属性写到 `Object.prototype`；`/getFlag` 判断的 `admin.аdmin == 1` 中属性名首字符是西里尔小写 `а`（U+0430，视觉与拉丁 `a` 相同），污染载荷必须使用同一码点才能让全局对象 `admin` 继承到该属性并返回 flag，用拉丁 `admin` 则完全不生效。

## 原理

- **污染入口**：`/signup` 先 `JSON.parse(JSON.stringify(req.body))`（bodyParser.json 已把请求体解析为对象），再 `clone(body)`；`clone` 是 `merge({}, a)`，递归遍历属性。JSON 解析出的 `__proto__` 是自有可枚举键（与对象字面量不同），merge 递归进入 `target.__proto__` 即 `Object.prototype`，最后一层赋值把攻击者键写到共享原型。
- **判断点**：`/getFlag` 中 `const admin = {}` 是普通对象；判断写作 `if (admin.аdmin == 1)`，其中 `аdmin` 是「U+0430（西里尔小写 а）+ dmin」，不是拉丁 `admin`。源码里另有一个 `var аdmin = JSON.parse(JSON.stringify(req.cookies))` 的局部变量（同样是西里尔首字符，未被使用），进一步制造视觉混淆。
- **为什么污染能满足判断**：`admin` 自身没有 `аdmin` 属性，属性访问沿 `__proto__` 链上溯到 `Object.prototype`；只要污染写入的键与判断读取的键在 Unicode 码点上完全一致（U+0430），`admin.аdmin` 就取到 `1`，`1 == 1` 成立，返回 flag。
- **为什么拉丁 `admin` 不生效**：`{"__proto__":{"admin":1}}` 写的是 `Object.prototype.admin`（U+0061）；判断读取的是 `Object.prototype.аdmin`（U+0430），返回 `undefined != 1`。同形字在这里不是过滤器绕过，而是** exploit 载荷必须精确匹配源码中不可见差异**的陷阱——照抄网页/文章里的拉丁字母会失败。
- **危害**：越过全局对象上的权限标志判断（本例直接取 flag）；真实业务中等价于污染 `isAdmin`/`role` 一类继承属性造成越权。

## 触发条件

- Node.js/Express + bodyParser.json（或等价 JSON 解析），用户可控 body 被传入递归 merge/clone。
- 权限判断读取的是普通对象（含全局对象、`res`、`req` 等继承 `Object.prototype` 的对象）上的属性，而非 `Map`/`Object.create(null)`/显式赋值。
- 判断使用的标识符/属性名可能含非 ASCII 同形字；攻击者能读到源码或通过对比测试确认码点。
- 污染与判断在同一 Node 进程内（单进程 Express 常见）。

## 利用步骤

1. 读源码并确认同形字：用编辑器显示不可见字符、`python -c "print([hex(ord(c)) for c in name])"` 或 VS Code 的 Unicode 高亮，区分拉丁 `a`(U+0061) 与西里尔 `а`(U+0430)。
2. 构造污染载荷，属性名使用 U+0430；为避免复制失真，优先用 JSON `\u` 转义：`{"__proto__":{"аdmin":1}}`。
3. `POST /signup`，`Content-Type: application/json`，触发 `clone(body)` 把 `Object.prototype.аdmin` 置 1。
4. `GET /getFlag`；判断读取继承属性成立，响应返回 flag。
5. 本题没有过滤 `__proto__`；若真实目标过滤了 `__proto__`，注意本实现下 `constructor.prototype` 路径无效——`isObject` 要求 `obj.constructor === Object`，而 `Object` 函数的 `constructor` 是 `Function`，merge 会走 else 直接赋值、不递归进原型，需要另找可控入口。

## PoC

```http
POST /signup HTTP/1.1
Host: target
Content-Type: application/json

{"__proto__":{"аdmin":1}}
```

```http
GET /getFlag HTTP/1.1
Host: target
```

```text
# 关键：属性名首字符是 U+0430（西里尔小写 а），不是 U+0061（拉丁 a）
# 判断源码：if (admin.аdmin == 1) { res.send("hackim19{}") }
```

说明：原文的代码块含该同形字，但正文给出的内联 payload 写作拉丁 `admin`，与判断码点不一致，照抄不会生效；本卡按代码块的 U+0430 构造，未在目标环境复跑。

## 变体与关联

- **同形字面**：除西里尔 `а`(U+0430) 外，常见还有 `е`(U+0435)/`о`(U+043E)/`р`(U+0440)、希腊字母等；审计与利用都要按码点核对。
- **污染入口替换**：`constructor.prototype`（注意本实现的 `isObject` 判定会挡住该路径）、Unicode 转义键名、表单解析（`qs`）等，见 [[web-nodejs-prototype-pollution-filter-bypass]]。
- **原语基础**：merge 与 JSON.parse 的 `__proto__` 差异见 [[web-nodejs-prototype-pollution-merge-json-parse]]；各 npm 库同类 sink 见 [[web-nodejs-prototype-pollution-library-sinks]]。
- **同类 CTF 链**：GYCTF2020 Ez_Express 用 `ı`→`I` 大写折叠注册 ADMIN 后走 ejs `outputFunctionName` RCE（见 [[web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass]]、[[web-nodejs-prototype-pollution-ejs-outputfunctionname-rce]]）；本卡则是判断侧同形字，二者都体现「不可见字符差异决定 payload 是否命中」。
- **边界**：判断改用 `Object.create(null)`、`Map`、自有属性检查（`hasOwnProperty`）或显式变量而非对象属性时失效；只过滤 `__proto__` 字面量时，本实现无法用 `constructor.prototype` 绕过（`isObject` 判定挡住了递归），需另找入口。

## 检测与防御

- 权限标志使用每请求独立状态或不可变用户 ID，不要依赖全局对象的继承属性；配置容器用 `Object.create(null)`/`Map`。
- 合并用户 JSON 前递归拒绝 `__proto__`/`constructor`/`prototype`，并对键名做 ASCII 白名单/规范化。
- 代码审计：对属性访问与标识符做 Unicode 码点检查，高亮非 ASCII 同形字；禁止在权限判断中使用同形字标识符。
- 检测：请求体出现 `__proto__`、`constructor`/`prototype` 或 `а` 等非 ASCII 转义键；同一会话先普通请求失败、后带同形字键请求成功的行为。
