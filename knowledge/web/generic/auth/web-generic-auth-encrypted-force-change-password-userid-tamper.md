---
id: web-generic-auth-encrypted-force-change-password-userid-tamper
title: 前端 SM2+AES 加密的强制改密接口：断点复现加密函数篡改 userId/userType 重置任意用户（含管理员）密码
type: scenario
domain: web
path: web/generic/auth
technique: encrypted-force-change-password-userid-tamper
aliases:
- 前端加密改密越权
- Access-Token 由 Cookie 派生
- 首次登录强制改密接口
- p(t,e) 加密函数复用
- 任意用户密码重置
- 加密请求体参数篡改
tags:
- web
- auth
- idor
- password-change
- account-takeover
- frontend-encryption
- sm2
- aes
- javascript
- devtools
- broken-access-control
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V848
  verified_at: '2026-11-16T06:35:58+08:00'
  notes: 已对照原文与全部13图核对：JSFinder 38个js/779条URL（图04）、Burp 263条可访问（图05）、request拦截器从cookie派生access-token（图06）、用户类型不能为空报错（图07）、click监听定位加密函数（图09）、p(t,e)中SM2(cipherMode C1C3C2)加密key+AES-CBC加密JSON数据返回key/content（图10）、篡改userId/userType后设置成功（图11）、管理员后台（图13）均一致。核对中修正PoC：SM2加密调用的mode由误写的CBC改为原文实际的C1C3C2（AES才是CBC）。dedup复核：与动态密钥前端加密越权（cosine 0.9065，数据越权枚举）、前端旧密码校验绕过等均为related非同链；dedup工具JSON因候选摘录未转义引号解析失败（已按文本输出核对），dup-scan无本篇pair。原文未给组件版本区间，未填affected_versions。未验证点：未对目标站点复跑。
---

## 一句话结论

SPA 站点的接口路径、加密逻辑与密钥全部暴露在 JS 中：登录后的「首次登录强制改密」接口不校验原密码，改密目标由加密请求体里的 `userId`/`userType` 决定；攻击者只要在 DevTools 中从按钮 click 事件断进加密函数 `p(t, e)`（SM2 加密密钥、AES-CBC 加密数据，结构类似 HTTPS），读出本次密钥与明文后重新加密任意 `userId`/`userType`，即可重置任意用户（含管理员）的密码并接管后台。

## 原理

- **前端加密不是安全边界**：浏览器必须能执行加密，key、算法与明文必然在运行时可得。断点查看 Local 变量或直接在 Console 调用页面自身的加密函数，就能构造任意密文，传输加密只能挡住不会调试的改包者。
- **该站点的加密结构**：核心函数 `p(t, e)` 接收密钥 `t` 与待加密数据 `e`；函数内先用 SM2（非对称）加密密钥并放入 `key` 字段，再用 AES（CBC，输出 hex）加密 `JSON.stringify(e)` 放入 `content` 字段，类似 HTTPS 的「非对称加密密钥 + 对称加密数据」模型。SM2 公钥在 JS 中，AES 密钥虽随请求生成，但断点处可直接读取。
- **改密接口的授权缺陷**：该 `/xx-password` 页面用于首次登录用户强制重置密码；接口在登录态下不要求输入原密码，服务端只校验 `Access-Token` 的真实性，随后直接从请求体取 `userId`/`userType` 定位用户并改密，未校验该 `userId` 是否属于当前会话——把 `userId` 换成管理员即可越权改密。
- **Access-Token 的设计缺陷**：登录成功后服务端下发 Cookie，前端 JS 提取该 Cookie 生成新的请求头 `Access-Token` 用于身份鉴别；登出后 Cookie 未被删除，仍能派生出可用 token。身份标识完全由客户端派生，服务端只验证 token 有效性，不把它与请求目标用户绑定。
- **为什么最终危害是垂直越权**：普通用户的 `userType` 与 `userId` 都在加密体内可控，伪造为管理员类型 + 管理员 id 后，服务端按参数走改密流程，普通账号即可重置管理员密码，形成「前端透明 → 加密可复现 → 参数篡改 → 后台接管」的完整链。

## 触发条件

- 站点为 JS 驱动的 SPA，接口路径与参数构造明文出现在 JS 中（可被 JSFinder 等工具批量提取）。
- 存在登录态可访问的强制改密/改密接口：不要求原密码，目标用户由请求参数（`userId`/`userType` 等）决定，而非取自服务端会话。
- 请求体经前端加密（SM2+AES 等非对称+对称组合），但加密函数可在浏览器中调试、复用。
- 服务端只校验 token 真实性，不校验参数中用户身份与会话主体的归属关系。
- 攻击者持有一个可登录的普通账号即可（无需管理员权限）。

## 利用步骤

1. 用 DevTools 与 JSFinder 等工具枚举前端 JS（原文对 38 个 js 提取出 779 条 URL，经 Burp 存活探测 263 个可直接访问），重点找加密函数与改密类接口路径。
2. 登录普通账号，进入强制改密页（原文为 `/xx-password`）；实测发现登录态下不填原密码即可改密。登出后 Cookie 未清除，前端仍能生成 `Access-Token` 头，确认 token 由 Cookie 派生。
3. 在「确定」按钮上打开 Event Listeners → click，跟进绑定函数，找到核心加密函数 `p(t, e)`；下断点后从 Local 面板读取密钥 `t` 与数据 `e`（含 `passWord`、`passWordAck`、`userType`、`userId`）。
4. 在断点处修改 `e.userId` 为目标用户 id、`e.userType` 为目标类型；或直接在 Console 调用 `p(t, e')` 生成新的 `key`/`content`。
5. 把新的 `key`/`content` 放回改密请求（携带会话 Cookie 与 `Access-Token` 头）发送，收到「设置成功」即完成目标账号改密。
6. 用目标账号新密码登录后台验证权限。生产环境不要遍历 userId（会造成大量账号被锁/被改），应先用已知目标 id 单点验证——原文由客户提供管理员 id 完成测试。

## PoC

加密函数形态（原文截图示意，函数名/库名按目标替换）：

```javascript
// p(t, e)：t 为密钥，e 为业务数据
function p(t, e) {
  var n = u.encrypt(t, { inputEncoding: "utf8", outputEncoding: "hex", mode: "C1C3C2" });   // SM2 加密密钥（原文图10：SM2 cipherMode=C1C3C2）
  var a = b.encrypt(JSON.stringify(e), t, { inputEncoding: "utf8", outputEncoding: "hex", mode: "CBC" }); // AES 加密数据
  return { key: n, content: a };
}

// 在 Console/断点处复用页面函数构造篡改请求
var body = p(t, {
  passWord: "NewPass@123",
  passWordAck: "NewPass@123",
  userType: "<目标用户类型>",
  userId: "<目标用户 id>"
});
// 发送 { key: body.key, content: body.content }，并带上 Cookie 与 Access-Token 头
```

```text
原始请求（脱敏）：POST /xx-password  { "key": "<SM2 密文>", "content": "<AES 密文>" }
解密后明文：{ passWord, passWordAck, userType, userId }
篡改后：userId 改为管理员 id，userType 改对应值，重新加密发送 → 设置成功
```

## 变体与关联

- 与 [[web-generic-auth-authenticated-change-password-idor]] 的对比：同属「改密接口信任客户端用户标识」；该卡是明文表单 `username` + `current-password` 爆破，本卡是加密 JSON 体 `userId/userType`、首次登录强制改密无需原密码，还叠加「前端加密可复现 + Cookie 派生 token + 登出不清 Cookie」，触发条件与 PoC 明显不同，故独立成卡。
- 与 [[code-analysis-reverse-dynamic-key-encrypted-api-idor]] 的对比：该卡是动态密钥 + 复用页面函数做数据越权枚举（pageSize/用户标识）；本卡密钥由 `p(t,e)` 随请求生成并在断点处直接读取，目标是改密接管，危害与步骤不同。
- 与 [[code-analysis-reverse-frontend-request-response-encryption-automation]]：本卡加密结构是「非对称加密密钥 + 对称加密数据」的 HTTPS 模型，定位（Event Listeners/断点）与复用页函数的方法同源。
- 变体：加密函数可直接在 Console 调用而无需断点；token 可能由 Cookie、localStorage 或内存值派生；目标参数名可能为 `uid`、`account`、`roleId`；若接口还校验旧密码，则转为爆破或寻找前端校验绕过。
- 边界：服务端从会话取改密目标、校验旧密码/短信验证码、token 由服务端签发并绑定操作对象时，链断开；前端加密密钥若为一次性 nonce 且服务端强绑定，复用难度上升。

## 检测与防御

- 防御：改密接口的目标用户必须从服务端会话获取，禁止客户端提交 `userId`/`userType`；强制首次改密也应验证旧密码或一次性凭证；所有对象级操作做归属校验。
- 防御：登出必须清除 Cookie/使 token 失效；token 应由服务端签发并绑定会话，不能由前端从 Cookie 派生身份头；敏感操作要求二次认证并审计。
- 防御：前端加密只用于传输机密性，不能替代授权校验；不要把「参数已加密/签名正确」当作信任依据。
- 检测：同一会话改密请求中的 `userId` 与会话用户不一致；同一 token 短时间修改多个账号密码；登出后旧 Cookie 仍能生成有效 `Access-Token` 并访问接口；短时间遍历 `userId`。
- 红队注意：生产环境遍历 id 会导致大量账号锁定/改密，应先取得目标 id 再单点验证；测试改密后立即验证并记录，避免破坏业务。
