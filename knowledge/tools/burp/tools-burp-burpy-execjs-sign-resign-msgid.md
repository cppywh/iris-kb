---
id: tools-burp-burpy-execjs-sign-resign-msgid
title: Burpy + execjs 自动重签前端加签接口：_msgid UUID 重生成与 MD5 排序签名回填双重编码 body
type: scenario
domain: tools
path: tools/burp
technique: burpy-execjs-sign-resign
aliases:
- 金融站点验签破解
- _msgid _sign 重签
- Burpy 自动加签
- execjs 调用前端签名函数
- 前端加签绕过
tags:
- web
- auth
- signature
- js-reverse
- execjs
- burpy
- md5
- parameter-tampering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V778
  verified_at: '2026-11-14T19:15:28+08:00'
  notes: 已对照原文与15张截图核对：uuid 布局(s[14]=4、(s[19]&0x3)|0x8、s[8/13/18/23]='-')、getSign 注入_key=ouE6yWvy/按键名排序/hex_md5大写、prepareRequestbody 注入 token/_msgid/app_id/redisIdBindCustno、Burpy encrypt 先改_msgid再删旧_sign重算、4条正则正反引号替换、config 与重签后响应(验证签名失败→flag 9999 业务错误)均与截图一致；已修正正文 BM 笔误与双重编码表述。未验证点：未在目标环境复跑，作者仅验签绕过未做账号接管，medium 定性如实。
---

## 一句话结论

金融站点对每个请求校验 `_msgid`（UUID 防重放）与 `_sign`（参数按键名排序拼接后 MD5 大写，并混入前端硬编码 `_key`）；把前端 `uuid()` 与 `getSign()` 函数抠到本地 sign.js 用 Python `execjs` 调用，在 Burpy 的 `encrypt(header, body)` 中先替换 `_msgid`、再从去掉旧 `_sign` 的参数字典重算签名并回填双重编码的 body，即可自动为任意篡改后的请求生成合法签名，绕过验签进行参数爆破/篡改。

## 原理

- 服务端验签依赖前端 JS 生成的签名：修改数据包或重放同一包都会返回「验证签名失败！」，说明签名覆盖了参数内容且 `_msgid` 参与防重放。签名是客户端可复算的完整性校验，不是不可伪造的信任根。
- `_msgid` 由 `uuid()` 生成：36 位、按 UUIDv4 布局（第 15 位固定 `4`、variant 位按 `(s[19] & 0x3) | 0x8` 设置、第 9/14/19/24 位为 `-`），其余字符来自 `Math.random()` 的十六进制，因此每次请求都不同。
- `_sign` 的算法在 `getSign(requestObject)`：先给字典注入私有键 `_key = "ouE6yWvy"`，收集所有键名升序排序，逐个拼 `key=value&`（空值置空字符串）后去掉末尾 `&`，再 `hex_md5(sb).toUpperCase()` 得到 `_sign`，最后删除 `_key`。因为排序是对称的，签名与参数顺序无关，但对参数值敏感——修改任何业务参数都必须重算。
- 关键联动：`_msgid` 本身也在参数字典内，脚本必须先写入新 `_msgid` 再计算 `_sign`，否则签名与包体不一致；body 以 str 形式传入（`literal_eval` 后按 `newbody[0]['params']` 取字典，即 JSON 数组包一层），原文脚本对普通引号与转义引号（`\"_msgid\":\"...\"`）两种形态各做一遍正则替换，以兼容 body 被二次编码的情况。
- Burpy 通过 PyRO 调用本地 Python：开启 Auto Enc/Dec 后，Burp 发请求前调用 `encrypt(header, body)`，脚本用 execjs 在 Node 中执行抠出的 JS 原函数，返回值替换请求，从而对 Repeater/Intruder 的每次改动实时重签。

## 触发条件

- 目标 API 的请求签名完全由前端 JS 生成且算法可获取（无服务端密钥/无混淆到不可复算的程度）；
- 签名覆盖的防重放字段（如 `_msgid`）也由客户端生成；
- 有 Burp + Burpy 插件 + Python + Node（execjs）环境；
- 攻击者有可登录的低权限账号用于取得合法 token 等固定参数。

## 利用步骤

1. 抓登录包，确认验签字段：修改或重放请求均返回「验证签名失败！」，定位 `_msgid`、`_sign` 与 body 结构（`{"code":"acct_login","params":{...,"_msgid":"...","_sign":"..."}}`）；
2. F12 全局搜索 `_msgid`，定位 `APP.uuId()`；搜索 `sign` 定位 `getSign()`，在调用栈中确认 `requestObject` 由业务参数 + 固定参数 token/msgid/app_id/redisIdBindCustno 拼成；
3. 把 `uuid()` 与 `getSign()`（及其依赖的 `hex_md5`）抠到 `sign.js`；用 Python execjs 调 `uuid` 与 `sign` 验证输出格式；
4. 编写 Burpy 脚本：`decrypt` 原样返回；`encrypt` 中 execjs 加载 sign.js → 生成 uuid → 解析 body 为字典 → 写入 `params._msgid`、删除旧 `_sign` → 调 sign 得新签名 → 用正则把 body 中的 `"_msgid":".*?"`（含转义形态 `\"_msgid\":\"...\"`）与 `"_sign"` 替换为新值；注意输入 body 为 str，返回也必须为 str；
5. Burpy 配置 Python 路径与脚本，开启 Auto Enc/Dec，修改任意参数后发包；响应不再是验签失败，而是正常业务错误/成功，说明验签已绕过。

## PoC

```python
import execjs, re
from ast import literal_eval

class Burpy:
    def decrypt(self, header, body):
        return header, body
    def encrypt(self, header, body):
        with open("sign.js", encoding="utf-8") as f:
            ctx = execjs.compile(f.read())
        uid = ctx.call("uuid")
        newbody = literal_eval(body)
        newbody[0]["params"]["_msgid"] = uid
        if "_sign" in newbody[0]["params"]:
            del newbody[0]["params"]["_sign"]
        sign = ctx.call("sign", newbody[0]["params"])
        body = re.sub('"_msgid":".*?"', '"_msgid":"%s"' % uid, body)
        body = re.sub('\\\\"_msgid\\\\":\\\\".*?\\\\"', '\\\\"_msgid\\\\":\\\\"%s\\\\"' % uid, body)
        body = re.sub('"_sign":".*?"', '"_sign":"%s"' % sign, body)
        body = re.sub('\\\\"_sign\\\\":\\\\".*?\\\\"', '\\\\"_sign\\\\":\\\\"%s\\\\"' % sign, body)
        return header, body
```

```javascript
// sign.js 核心（原文）
function uuid(){ /* s[14]='4'; variant 位; 随机 hex 拼接 */ }
function sign(requestObject){
  requestObject._key = "ouE6yWvy";
  var keys=[]; for (var k in requestObject) keys.push(k); keys.sort();
  var sb=""; for (var i=0;i<keys.length;i++){ var v=requestObject[keys[i]]||""; sb+=keys[i]+"="+v+"&"; }
  if (sb.indexOf("&")!=-1) sb=sb.substring(0, sb.length-1);
  requestObject._sign = hex_md5(sb).toUpperCase(); delete requestObject._key;
  return requestObject._sign;
}
```

## 变体与关联

- 变体：不抠 JS 而用 JSRPC/autoDecoder 在浏览器上下文直接调用原函数；或把签名算法用 Python/Node 重写（对混淆不友好）。
- 关联：[[tools-burp-burpy-pyro-python-auto-encrypt-decrypt]]（Burpy 插件接口与 PyRO 机制）、[[tools-burp-js-debug-sign-reverse-java-extension-resign]]（同一验签绕过用自研 Java 扩展实现）、[[tools-burp-signme-graalvm-js-rule-hash-sign-replay]]（SignMe 插件 GraalVM 规则重算）、[[web-generic-auth-js-signature-jsrpc-autodecoder]]（JSRPC+autoDecoder 运行时代签）、[[code-analysis-reverse-obfuscation-js-sign-execjs-dependency-patch]]（execjs 扣 JS 的依赖补齐）、[[web-generic-auth-client-nonce-weak-sha1-signature-forgery]]（客户端 nonce+无密钥签名可复现的通用原理）。
- 边界：若服务端签名混入不可获取的密钥、或 `_msgid` 与时间强绑定且服务端做时间窗/nonce 去重，则需要额外条件；本例响应被正常解析说明签名校验已过。

## 检测与防御

- 检测：同一账号/会话出现 `_msgid` 规律变化且高频切换参数（爆破特征）；请求体签名与参数不匹配的历史失败日志；客户端 JS 中存在硬编码签名密钥。
- 防御：签名密钥移入服务端并与会话绑定；`_msgid`/nonce 服务端下发并在服务端去重；关键接口加验证码与频率限制，使单纯重签无法直接爆破。
