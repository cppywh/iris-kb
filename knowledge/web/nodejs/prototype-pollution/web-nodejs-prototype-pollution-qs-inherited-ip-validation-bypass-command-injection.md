---
id: web-nodejs-prototype-pollution-qs-inherited-ip-validation-bypass-command-injection
title: Express body-parser 原型污染：ping[__proto__][ip] 写入继承属性，绕过 Object.keys 校验后拼入 shell 命令
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: qs-prototype-pollution-inherited-property-validation-bypass-command-injection
aliases:
- body-parser 原型污染命令注入
- ping[__proto__][ip]
- Object.keys 校验绕过
- 继承属性命令注入
- node-cmd 原型污染
tags:
- nodejs
- javascript
- prototype-pollution
- body-parser
- qs
- command-injection
- validation-bypass
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V860
  verified_at: '2026-11-16T12:50:28+08:00'
  notes: 已对照原文10090第13题代码核对：ping.time 强制 Number 且 1-10，Object.keys(ping).length != 1 时才对 ping.ip 做 isValidIP 正则；利用 ping[__proto__][ip]=|cat /flag&ping[time]=10 使自有键只有 time、ip 走原型继承，绕过校验后被拼入 nodeCmd.run('ping -c '+time+' '+ip')，payload 与原文完全一致。dedup 候选为 ejs/pug/jade 模板 sink 与 for-in 继承链（related），本卡差异在校验短路阶段，非同链；dup-scan 未涉及。CTF 题无版本/CVE（body-parser/qs 具体版本原文未给）。未验证点：PoC 未复现。
---

## 一句话结论

Express 用 `bodyParser.urlencoded({extended:true})` 解析请求体时，老版本 `qs` 允许 `ping[__proto__][ip]=...` 把 `ip` 写到 `Object.prototype`；应用用 `Object.keys(ping).length` 与 `ping.ip` 做条件校验，污染后的 `ip` 是继承属性、不计入 `Object.keys`，从而绕过 IP 正则校验，随后又被直接拼进 `ping -c <time> <ip>` 的 shell 命令，形成命令注入。

## 原理

- **污染入口**：`body-parser` 的 `urlencoded({extended:true})` 底层用 `qs` 解析嵌套参数。旧版 `qs` 未屏蔽 `__proto__`，请求体 `ping[__proto__][ip]=|cat /flag` 会被展开成对 `ping.__proto__.ip` 的赋值，即污染 `Object.prototype.ip`。
- **校验被绕过**：代码只在"参数数量不为 1 且 `ping.ip` 存在"时才做 IP 正则校验：
  ```js
  if (Object.keys(ping).length != 1 && ping.ip !== undefined && ping.ip != '') {
      if (!isValidIP(ping.ip)) { res.send('invalid ip addr'); return; }
  }
  ```
  请求只显式传 `ping[time]=10` 时 `Object.keys(ping).length === 1`，条件短路，IP 校验整体跳过；而 `ping.ip` 通过原型链仍能读到被污染的值（`__proto__.ip`）。
- **注入点**：随后 `ip = ((ping.ip !== undefined && ping.ip != '') ? ping.ip : '114.114.114.114')` 取到继承的 `ip`，再执行 `nodeCmd.run('ping -c ' + time + ' ' + ip)`。`node-cmd` 经 shell 执行，`ip=|cat /flag` 使最终命令变为 `ping -c 10 |cat /flag`，管道后命令被执行。
- 为什么成立：`Object.keys` 只枚举自有可枚举属性，原型链上的污染值不计入数量检查却能被普通属性读取命中——用"自有属性数量"做校验、用"属性是否 undefined"做取值，是两套不一致的判断。

## 触发条件

- Node.js 应用使用 `body-parser` 的 `urlencoded({extended:true})` 或直接 `qs` 解析请求体，且版本允许 `__proto__` 键穿透（较老版本；新版 qs 默认忽略 `__proto__`）；
- 应用对请求体字段做"自有键数量"校验，但取值时沿原型链读取；
- 该字段最终进入命令拼接/模板/危险 sink。

## 利用步骤

1. 确认 `/ping` 接受 `application/x-www-form-urlencoded`，且 `ping[time]` 正常生效。
2. 构造请求体，显式只给 `time` 一个自有键，同时用 `ping[__proto__][ip]` 污染原型：
   `ping[__proto__][ip]=|cat /flag&ping[time]=10`
3. 服务端跳过 IP 校验，读取继承的 `ip`，执行 `ping -c 10 |cat /flag`，响应中回显命令输出。

## PoC

```
POST /ping HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

ping[__proto__][ip]=|cat /flag&ping[time]=10
```

## 变体与关联

- 同类绕过：把校验写为 `if (Object.keys(obj).length > 1)`、`for...in` 只校验自有键、`hasOwnProperty` 与 `in` 混用等，都可能被继承属性绕过。
- 若目标 `qs` 已过滤 `__proto__`，可尝试 `constructor[prototype][ip]`、嵌套键、Unicode 转义等替代污染路径（见库内 web-nodejs-prototype-pollution-filter-bypass 卡）。
- 污染后若走 `for...in` 遍历命令配置对象，则进入库内 web-nodejs-prototype-pollution-forin-inherited-command-exec 卡的执行链；本卡差异是校验阶段直接用 `Object.keys` 数量短路。

## 检测与防御

- 升级 `qs`/`body-parser`，禁用请求体中的 `__proto__`、`constructor`、`prototype` 键；或改用 `extended:false` 的扁平解析。
- 校验与取值统一使用自有属性（`Object.hasOwn`/`hasOwnProperty`），不要用 `Object.keys().length` 作为唯一门禁；命令执行使用参数数组 `execFile` 而非 shell 拼接。
- 检测：审计请求体中出现 `__proto__`/`constructor[prototype]` 的请求，以及 ping/网络诊断类接口参数中出现 `|`、`;`、`$()` 等 shell 元字符。
