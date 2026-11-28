---
id: web-nodejs-prototype-pollution-library-sinks
title: npm 库原型链污染 sink 速查：undefsafe/merge/lodash 系列/safe-obj/safe-flat/jQuery/console.table 的触发函数与版本
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: nodejs-library-prototype-pollution-sink-inventory
aliases:
- 原型链污染库清单
- undefsafe 原型链污染
- merge.recursive 污染
- lodash 原型链污染
- safe-obj expand 污染
- safe-flat unflatten 污染
- jQuery extend 原型污染
- console.table 原型污染
tags:
- nodejs
- javascript
- prototype-pollution
- npm
- lodash
- undefsafe
- source-audit
- dependency
cve:
- CVE-2019-10795
- CVE-2020-28499
- CVE-2019-10744
- CVE-2018-3721
- CVE-2018-16487
- CVE-2020-8203
- CVE-2021-25928
- CVE-2021-25927
- CVE-2019-11358
- CVE-2022-21824
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
affected_versions: undefsafe <2.0.3；merge <2.1.1；lodash.defaultsDeep <4.17.12；lodash.merge <4.17.5；lodash.mergeWith <4.17.11；lodash.zipObjectDeep <4.17.20；safe-flat 2.0.0–2.0.1；Node.js console.table <12.22.9 / <14.18.3 / <16.13.2 / <17.3.1（原文标记；safe-obj、jQuery、lodash.set/setWith 原文未给受影响版本）
verification:
  verified_by: verifier-V743
  verified_at: '2026-11-14T08:15:39+08:00'
  notes: 已对照原文全文与本地61张图片(img/01-61)逐张核对：undefsafe 2.0.3修复(getOwnPropertyNames检查)、merge.recursive(CVE-2020-28499)修复跳过__proto__/constructor/prototype、lodash defaultsDeep/merge/mergeWith/set/zipObjectDeep源码与PoC输出、safe-obj/safe-flat源码与PoC、zipObjectDeep CVE-2020-8203 NVD页均与卡一致。修正两处：jQuery段原文只给PoC(jquery-3.3.1)，卡内<3.4.0为CVE修复版本，已改写措辞区分；safe-obj expand的props.length===1说明已按源码改为首段__proto__命中继承getter后下钻到Object.prototype、末段赋值落原型。affected_versions此前留空因单卡跨多库，现按原文标记汇总为复合字段(safe-obj/jQuery/lodash.set原文未标版本未写入)。dedup top为卡自身，其余lodash-ejs escapeFunction等为相关非同链；dup-scan无本卡pair。原文外链图(xzfile.aliyuncs.com)未下载，staging notes已如实注明。未在本机执行各旧版库PoC。
---

## 一句话结论

npm 生态中一批常用工具函数把用户可控的“路径字符串/键名”逐层拆分后写入对象，遇到 `__proto__` 或 `constructor.prototype` 时写入会落到 `Object.prototype`：undefsafe（<2.0.3）、merge.recursive（<2.1.1）、lodash 的 defaultsDeep/merge/mergeWith/set/zipObjectDeep（各自旧版本）、safe-obj（expand）、safe-flat（2.0.0–2.0.1 unflatten）、jQuery.extend(true) 与 Node 内置 console.table 都是典型 sink；识别这些函数并确认版本即可快速判断应用是否存在原型链污染入口。

## 原理

- **共同模式**：函数接受“目标对象 + 用户可控的键名/路径 + 值”，沿路径逐层取对象再赋值。正常路径如 `a.b.c` 写入嵌套对象；当键名是 `__proto__` 时，取到的“下一层对象”是 `Object.prototype`，最后的赋值改写的就是所有对象共享的原型。
- **审计要点**（从库源码找原型污染）：
  1. 键名拆分：`path.split('.')`、`split(separator)`、`Object.keys(...).forEach`、`reduce` 逐层下钻；
  2. 赋值落点：`obj[key] = value`、`Object.assign`、`defineProperty`、`_.set`/`baseSet`；
  3. 校验缺失：未过滤 `__proto__`/`constructor`/`prototype`，或过滤只覆盖字面量 `__proto__`（`constructor.prototype` 仍可用）；
  4. 输入来源：`JSON.parse` 生成的 `__proto__` 是自有可枚举键（对象字面量不是），这是 merge/JSON 场景能成立的关键。
- **各库具体触发链与文章标注的版本**：
  - **undefsafe < 2.0.3（CVE-2019-10795）**：`undefsafe(obj, path, value)` 支持按路径赋值；`a(test,'__proto__.toString', fn)` 把函数写到原型。2.0.3 起增加 `Object.getOwnPropertyNames(obj).indexOf(key) === -1` 的自有属性检查。
  - **merge < 2.1.1（CVE-2020-28499）**：`merge.recursive(obj, payload)` 递归合并，`{"x":{"__proto__":{"polluted":"yes"}}}` 污染原型；修复在合并循环中跳过 `__proto__`/`constructor`/`prototype`。
  - **lodash.defaultsDeep < 4.17.12（CVE-2019-10744）**：`defaultsDeep({}, JSON.parse('{"constructor":{"prototype":{"whoami":"Vulnerable"}}}'))`；修复直接 check `constructor`。
  - **lodash.merge < 4.17.5（CVE-2018-3721）**：`merge({}, JSON.parse('{"__proto__":{"polluted":"yes"}}'))`；旧版 `baseMerge`/`assignMergeValue` 允许键名直达原型。
  - **lodash.mergeWith < 4.17.11（CVE-2018-16487）**：与 merge 同走 `baseMerge`，customizer 参数不改变污染路径。
  - **lodash.set / setWith（CWE-400，原文未标版本）**：`set({}, "__proto__[test]", "123")` 经 `baseSet→assignValue→baseAssignValue` 写入；新版在 `baseAssignValue` 对 `__proto__` 做特殊处理（defineProperty/过滤），旧版直接赋值。
  - **lodash.zipObjectDeep < 4.17.20（CVE-2020-8203）**：`zipObjectDeep(['__proto__.z'],[123])` 经 `baseZipObject` 调 `baseSet`，与 set 共用 sink。
  - **safe-obj（CVE-2021-25928）**：`safeObj.expand(obj, '__proto__.polluted', 'Yes! Its Polluted')`；`expand` 把 path 按 `.` 拆分，首段 `prop` 若 `in obj`（`__proto__` 命中继承 getter）则直接下钻到 `obj['__proto__']`（即 `Object.prototype`）再以剩余路径递归，最后一段时 `obj[props.shift()] = thing` 落到原型上（若单段路径就是 `__proto__`，则直接改写原型对象引用）。
  - **safe-flat 2.0.0–2.0.1（CVE-2021-25927）**：`safeFlat.unflatten({"__proto__.polluted": "Yes! Its Polluted"}, '.')`；内部 `key.split(separator).reduce((o,k,i)=>...)` 逐层合并，`o['__proto__']` 返回原型后继续写 `polluted`。
  - **jQuery 的 $.extend(true)（CVE-2019-11358；受影响 jQuery < 3.4.0，原文只给 PoC 未标版本）**：`$.extend(true, {}, JSON.parse('{"__proto__":{"exploit":"x"}}'))` 在**浏览器端**污染 Object.prototype，后续所有对象继承该属性。
  - **Node 内置 console.table（CVE-2022-21824，<12.22.9、<14.18.3、<16.13.2、<17.3.1）**：`console.table([{a:1}], ['__proto__'])` 的列名处理进入原型路径，触发运行时原型污染。
- **为什么危害大**：污染写入的是进程级共享的 `Object.prototype`，同一 Node 进程内所有后续对象都会继承；结合模板引擎/子进程等 gadget 可升级为 RCE（见关联卡）。

## 触发条件

- 目标应用（或其依赖）把这些库函数直接用在用户可控数据上：请求体 JSON 的 merge/clone、配置项 set、查询参数到对象路径、模板上下文合并等。
- 库版本处于文章标注的受影响范围（或存在等价的自研 merge/expand/unflatten 逻辑）。
- 攻击者能提交包含 `__proto__`（JSON 解析后为自有键）或 `constructor.prototype` 的载荷；过滤未覆盖等价路径。
- jQuery/console.table 场景分别需要浏览器端合并用户 JSON、或服务端以受影响 Node 版本运行且列名可控。

## 利用步骤

1. 指纹：从 `package.json`/`package-lock.json`、前端 bundle、`node_modules` 版本或报错栈确认库与版本；`npm ls <pkg>`、`npm audit` 可辅助。
2. 选择 sink：merge 类走 `{"__proto__":{"key":"value"}}`；defaultsDeep 类走 `{"constructor":{"prototype":{...}}}`；set/expand/unflatten 类走 `__proto__.key` 路径字符串。
3. 本地验证：Node 里 `require` 对应库执行最小 PoC，检查 `({}).polluted` 是否被写入；浏览器端检查 `{}.exploit`。
4. 在目标上投放：把载荷放进目标使用该库的入口（JSON body、表单、配置接口），随后触发读取污染键的业务逻辑或 RCE gadget（ejs/jade/pug/lodash.template 等）。
5. 若只过滤 `__proto__`，改用 `constructor.prototype` 或 JSON Unicode 转义（见 `web-nodejs-prototype-pollution-filter-bypass`）。

## PoC

文章给出的各库最小验证（Node 环境逐条执行，检查 `({}).polluted` / `Object.prototype`）：

```js
// undefsafe < 2.0.3
require('undefsafe')({}, '__proto__.toString', function(){ return 'just a evil!' });
// merge < 2.1.1
require('merge').recursive({x:{y:1}}, JSON.parse('{"x":{"__proto__":{"polluted":"yes"}}}'));
// lodash.defaultsDeep < 4.17.12
require('lodash').defaultsDeep({}, JSON.parse('{"constructor":{"prototype":{"whoami":"Vulnerable"}}}'));
// lodash.merge < 4.17.5 / mergeWith < 4.17.11
require('lodash').merge({}, JSON.parse('{"__proto__":{"polluted":"yes"}}'));
require('lodash').mergeWith({}, JSON.parse('{"__proto__":{"polluted":"yes"}}'));
// lodash.set / zipObjectDeep
require('lodash').set({}, '__proto__[test]', '123');
require('lodash').zipObjectDeep(['__proto__.z'], [123]);
// safe-obj / safe-flat
require('safe-obj').expand({}, '__proto__.polluted', 'Yes! Its Polluted');
require('safe-flat').unflatten({'__proto__.polluted': 'Yes! Its Polluted'}, '.');
```

浏览器端：

```js
let exp = $.extend(true, {}, JSON.parse('{"__proto__": {"exploit": "fake_s0u1"}}'));
console.log({}.exploit);   // 受影响的 jQuery 版本输出 fake_s0u1
```

Node 运行时：

```js
console.table([{x:1}], ["__proto__"]);   // 受影响 Node 版本可触发原型污染
```

## 变体与关联

- 过滤绕过：`constructor.prototype`、嵌套顶层键、Unicode 转义、表单解析绕过见 `web-nodejs-prototype-pollution-filter-bypass`；`key in target` 继承属性路径见 `web-nodejs-prototype-pollution-inherited-property-subkey`。
- 基础原理与 JSON.parse 差异见 `web-nodejs-prototype-pollution-merge-json-parse`。
- 污染到 RCE 的 gadget：`web-nodejs-prototype-pollution-ejs-outputfunctionname-rce`（CVE-2022-29078）、`web-nodejs-prototype-pollution-jade-line-debugitem-rce`、`web-nodejs-prototype-pollution-pug-block-line-ast-injection-rce`、`web-nodejs-prototype-pollution-lodash-template-sourceurl-rce`、`web-nodejs-prototype-pollution-node-options-preload-rce` 等。
- 自研 merge/expand 逻辑同样适用审计要点；业务侧 `for...in` 执行继承键的链见 `web-nodejs-prototype-pollution-forin-inherited-command-exec`。

## 检测与防御

- 依赖治理：升级到各库修复版本（undefsafe ≥2.0.3、merge ≥2.1.1、lodash ≥4.17.21、safe-obj/safe-flat 修复版、jQuery ≥3.4.0），用 `npm audit`/SCA 持续扫描；锁文件固定版本。
- 代码层：合并用户输入前过滤 `__proto__`/`constructor`/`prototype`（含等价路径），或使用 `Object.create(null)`/`Map` 作为配置容器；对输入做 schema 白名单。
- 运行时：`Object.freeze(Object.prototype)` 可阻断大多数原型污染（需评估兼容性）；监控对 `Object.prototype` 的异常写入与 `{}.polluted` 类探测。
- 前端：不要用 `$.extend(true)` 合并不可信 JSON；升级 jQuery 或改用安全合并。
