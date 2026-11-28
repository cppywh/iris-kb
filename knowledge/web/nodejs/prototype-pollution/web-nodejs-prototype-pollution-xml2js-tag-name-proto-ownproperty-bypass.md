---
id: web-nodejs-prototype-pollution-xml2js-tag-name-proto-ownproperty-bypass
title: xml2js <= 0.4.23 标签名 __proto__ 原型污染（CVE-2023-0842）：解析结果原型被替换，hasOwnProperty 权限判断被绕过
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: xml2js-tag-name-proto-prototype-pollution
aliases:
- xml2js 原型污染
- CVE-2023-0842
- xml2js __proto__
- XML 标签名 __proto__
- parseString __proto__ 绕过
- hasOwnProperty 绕过 原型链
tags:
- nodejs
- prototype-pollution
- xml
- xml2js
- cve-2023-0842
- access-control
- hasownproperty
cve:
- CVE-2023-0842
severity: high
confidence: high
affected_versions: xml2js <= 0.4.23
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V730
  verified_at: '2026-11-14T05:28:14+08:00'
  notes: 已对照原文与图01-07核对：CVE-2023-0842、影响版本 xml2js <= 0.4.23、Severity High、修复 commit 581b19a、PoC 代码与输出（正常 Unauthorized Action / 恶意 admin）、parseString→saxParser.write(str).close()、sax openTag→emitNode(parser,'onopentag',parser.tag)、emit 的 parser[event](data)、xml2js onopentag 中 obj['#name']=node.name 后 obj={_:'',#name:'__proto__'} 并 stack.push(obj) 均与截图一致。已修正步骤6表述颠倒（原文受影响<=0.4.23，修复版0.5.0+才拒绝该标签）。原理中 onclosetag explicitRoot 的 obj[nodeName]=old 为解释原型替换所必需的背景补充（原文只走到 onopentag），表述与 xml2js 默认行为一致。dedup 与 xml2json 标签名 __proto__ 卡为不同库/不同 sink（本卡污染解析结果对象原型并绕过 hasOwnProperty，既有卡污染 Object.prototype 改写未声明全局变量），非同链，保留成立。PoC 未本机复跑。
---

## 一句话结论

xml2js（<= 0.4.23）把 XML 标签名直接当作结果对象的键，未过滤 `__proto__`；攻击者提交 `<__proto__><role>admin</role></__proto__>`，解析根节点时会执行 `obj["__proto__"] = old`，把返回对象的原型替换为攻击者构造的对象，于是 `user.hasOwnProperty("role")` 为假、而 `user.role[0]` 仍是 `admin`，基于自有属性的角色/权限判断被绕过（CVE-2023-0842，原文影响版本 xml2js <= 0.4.23）。

## 原理

- **调用链**：`require('xml2js').parseString(xml, cb)` → `Parser.prototype.parseString` 调 `this.saxParser.write(str).close()` → sax 的 `write` 在处理标签时调用 `openTag` → `emitNode(parser, 'onopentag', parser.tag)` → `parser['onopentag'](data)`，进入 xml2js `lib/parser.js` 的 `onopentag`。
- **标签名进入对象键**：`onopentag` 中 `obj = {}`、`obj[charkey] = ""`，随后执行 `obj["#name"] = node.name` 并把 obj 压栈。对 `<__proto__>`，此时 obj 为 `{_: "", "#name": "__proto__"}`；子节点解析完成后该对象被组装为解析结果。
- **`__proto__` 触发原型替换**：`onclosetag` 用 `obj["#name"]` 作为键把子对象挂到父对象/结果对象上；根节点默认走 `explicitRoot` 分支（`obj = {}; obj[nodeName] = old`），即 `obj["__proto__"] = old`。`__proto__` 是访问器：赋一个对象等于设置该对象的 `[[Prototype]]`，所以最终返回的 user 对象的原型就是攻击者构造的 `{role: ['admin']}` 对象。
- **为什么能绕过检查**：`user.hasOwnProperty("role")` 只检查自有属性，原型链上的 `role` 不算；但 `user.role` 会沿原型链取到 `['admin']`，`user.role[0]` 输出 `admin`。任何"用 hasOwnProperty/自有键判断角色或权限、再用属性读取取值"的代码都会出现判断与取值不一致，攻击者既保留管理员属性值又不触发恶意角色检查。
- **与全局 Object.prototype 污染的区别**：本 PoC 在默认选项下污染的是解析结果对象自身的原型链；如果应用后续把解析结果与共享对象合并/赋值（merge、extend、config 赋值），才可能进一步扩大为全局原型污染。CVE 描述的"编辑 __proto__ 属性、向对象添加新属性"与此一致。
- **修复**：上游 commit 581b19a 在解析时禁止把来自 XML 内容的 `__proto__` 键添加到 JS 对象；修复版本为 0.5.0（原文只明确影响 <= 0.4.23）。

## 触发条件

- Node.js 应用使用 xml2js <= 0.4.23 的 `parseString` 解析用户可控 XML（上传文件、请求体、配置、第三方数据等）。
- 解析结果被业务代码按属性读取，且安全判断依赖 `hasOwnProperty`、自有键枚举或其他"自有属性"语义。
- 目标未对 XML 标签名做 `__proto__`/`constructor`/`prototype` 过滤，也未升级到修复版本。
- 若要把对象级原型污染升级为全局影响，还需存在将解析结果合并进共享对象的二次 sink。

## 利用步骤

1. 确认目标使用 xml2js 解析 XML（package.json/package-lock、依赖树、XML 接口报错特征均可辅助判断），版本 <= 0.4.23。
2. 构造恶意 XML：把需要伪造的属性放在 `__proto__` 标签下，例如 `<__proto__><role>admin</role></__proto__>`；也可用属性形式构造目标对象。
3. 提交给解析入口（原文为本地 PoC：`parseString(userProp, cb)`）。
4. 观察业务行为：`user.hasOwnProperty("role")` 为 false、`user.role` 可取到攻击者值，权限判断走 else/放行分支（原文输出 `Unauthorized Action`（正常请求）与 `admin`（恶意请求）对照）。
5. 若业务存在合并/赋值 sink，继续把解析对象并入配置或会话对象，扩大污染范围。
6. 版本核对：受影响版本为 xml2js <= 0.4.23；升级到 0.5.0+ 后 `__proto__` 标签会被拒绝或抛错。

## PoC

```javascript
var parseString = require('xml2js').parseString;

const update_user = (userProp) => {
    // design: A user cannot alter his role. This way we prevent privilege escalations.
    parseString(userProp, function (err, user) {
        if (user.hasOwnProperty("role") && user?.role.toLowerCase() === "admin") {
            console.log("Unauthorized Action");
        } else {
            console.log(user?.role[0]);
        }
    });
};

// normal：被策略拦住
update_user("<role>admin</role>");        // 输出 Unauthorized Action

// attacker：hasOwnProperty 为 false，但 user.role 沿原型链取到 admin
update_user("<__proto__><role>admin</role></__proto__>");  // 输出 admin
```

## 变体与关联

- 变体：`__proto__` 标签内嵌多层子节点，向原型注入更多属性；若应用把结果对象合并到其他对象，可转为全局原型污染。
- 变体：不同选项（`explicitRoot`、`explicitArray`、`mergeAttrs`）下 `__proto__` 键的落点不同，但根因相同——标签名未过滤地作为对象键。
- 关联：[[web-nodejs-prototype-pollution-xml2json-tag-name-proto]]（另一个 XML→JSON 库 xml2json 的同类标签名 `__proto__` 污染，sink 为未声明全局变量；本卡为 xml2js/CVE-2023-0842，sink 为 hasOwnProperty 权限判断，库与 CVE 均不同）。
- 关联：[[web-nodejs-prototype-pollution-filter-bypass]]（`constructor.prototype` 等特殊键过滤绕过）、[[web-nodejs-prototype-pollution-inherited-property-subkey]]（继承属性作为键的同类问题）。
- 边界：使用 `Object.create(null)`/`Map` 保存解析结果、显式过滤特殊键、升级到 0.5.0+，或安全判断不依赖自有属性语义时，本链不成立。

## 检测与防御

- 检测：XML 输入中出现 `__proto__`、`constructor`、`prototype` 标签名；解析结果对象出现异常的继承属性；业务上出现"判断为无权限但实际取到了高权属性值"的不一致日志。
- 防御：升级 xml2js 到 0.5.0 及以上；解析前对标签名/属性名做特殊键过滤；解析结果使用 `Object.create(null)` 或 `Map` 承载；业务侧不要用 `hasOwnProperty`/自有键作为安全边界，应使用独立字段与显式 schema 校验。
- 加固：对解析后的对象做白名单字段提取；`Object.freeze(Object.prototype)` 作为兜底；监控依赖版本与已知 CVE。
