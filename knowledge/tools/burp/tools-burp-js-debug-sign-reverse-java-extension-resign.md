---
id: tools-burp-js-debug-sign-reverse-java-extension-resign
title: 前端 JS 断点还原 URL 参数签名（排序+固定盐 MD5）并写自研 Burp 扩展逐请求重算 api_sign
type: scenario
domain: tools
path: tools/burp
technique: js-debug-sign-reverse-java-burp-extension-resign
aliases:
- api_sign 重算
- 签名保护接口改包
- 自研 Burp 插件重签
- processHttpMessage 重签名
- 参数排序 MD5 签名
- JS 断点还原签名算法
- Repeater 自动更新签名
tags:
- burp
- java-extension
- signature
- md5
- js-reverse
- api-testing
- repeater
- h5
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V753
  verified_at: '2026-11-14T12:33:57+08:00'
  notes: 已对照原文与61张图逐图核对：图06/07确认排序+盐 AliJda1/Iddw2 分支与 decodeURIComponent(c.split('&').sort().join('&'))，图08/09确认 MD5 小写与 api_sign=76c8...，图10/11确认 TOOL_REPEATER 下先 removeParameter 再 buildParameter(PARAM_URL)，图12/13/14确认改包后返回 422/429 且控制台打印新签名；与 SignMe/BurpCrypto/JsRpc 等既有卡为同题不同载体，非同一链。未验证点：未编译运行插件、未实测目标；BurpA→Xray→BurpB 联动按 merge 未单独立卡，核对为与既有 autoDecoder-xray 卡同链合理。
---

## 一句话结论

对用 `api_sign` 之类查询参数做完整性校验的 H5/公众号接口，先在 DevTools 里按参数名定位签名函数、断点单步还原出「全部 URL 参数排序后与硬编码 app_key/app_pwd、固定盐串拼接再取 MD5」的算法，再写一个自研 Burp Java 扩展在 `processHttpMessage` 中对 Repeater 发出的每个请求先删旧签名、按同一算法重算并写回 `api_sign`，改参数、上 Intruder 就不再被「sign invalid」挡住。

## 原理

- **签名只是客户端可复算的 Hash**：服务端收到请求后用同样算法对业务参数重算并比对 `api_sign`，任何参数被改动、增加或删除都会让结果不同，因此直接改包必失败（本例改 `icon_type` 后返回「sign invalid」）。但算法与全部材料（app_key、app_pwd、盐串）都随前端 JS 下发，攻击者可以在本地复刻整套计算，签名就从「防篡改」退化为「格式校验」。
- **JS 断点定位与还原**：在 Sources 全局搜索 URL 中的签名参数名 `api_sign`，可在打包后的 JS 中找到计算行；对该行下断点并触发页面请求，单步步入签名函数后，调试器「本地」面板会直接暴露函数入参与中间变量。本例函数内的关键行为：
  - 取出 URL 参数串后执行 `decodeURIComponent(c.split("&").sort().join("&"))`，即**先按 `name=value` 字符串排序再拼接**；
  - 拼接固定材料：`c = app_key + "Oic" + app_pwd + "QeeeS99u3d" + c + app_key + app_pwd`；
  - 最后取 MD5 小写 hex 作为 `api_sign`。同一函数里还有按平台分支的另一组盐（`AliJda1`/`Iddw2`），说明盐串可能随客户端平台/版本切换，还原时要连同分支一起确认。
- **为什么必须在插件里先删旧签名**：`api_sign` 本身也在 URL 参数列表里，若不先 `removeParameter` 再收集参数，旧签名会被当成业务参数参与排序，算出的新签名永远不匹配；插件的正确顺序是「删 `api_sign` → 收集剩余 URL 参数 → 排序拼接 → MD5 → 把新签名加回 URL」。
- **时间戳/令牌参数的处理**：本例 `timestamp`、`session_token`、`access_token` 等都是 URL 参数，全部参与排序与签名；插件对当前请求里实际存在的参数重算，所以只要这些参数本身被服务端接受（时间窗未过期、令牌有效），签名就能通过。若服务端有严格时间窗，还需在签名前把 `timestamp` 刷新为当前时间。
- **Java 与 JS 排序等价性**：`Arrays.sort(String[])` 与 JS `Array.prototype.sort()` 对 ASCII 参数的字典序一致（均按 UTF-16 码元比较），因此可以直接在 Java 侧复刻 `split("&")` + 排序；含非 ASCII 参数时需实测确认排序结果一致。

## 触发条件

- 接口请求把签名放在 URL 查询参数（本例 `api_sign`），改动业务参数后返回「sign invalid」「签名错误」等。
- 签名算法可在浏览器 DevTools 中定位：参数名可搜索、函数未被完全虚拟化、断点可命中。
- 签名材料全部来自客户端（硬编码 app_key/app_pwd、固定盐串、请求内参数），服务端没有用一次性挑战或服务端独占密钥参与签名。
- 能加载自研 Burp 扩展（Extender → Add），且目标为授权测试范围。

## 利用步骤

1. 抓取原始请求并原样重放确认基线成功；修改任一业务参数（如 `icon_type=11`）重放，记录「sign invalid」响应。
2. 在 DevTools Sources 全局搜索 `api_sign`，定位签名计算行；格式化 JS 后在该行或相关 XHR 断点上下断点，触发页面请求使断点命中。
3. 单步步入签名函数，读取局部变量：确认排序方式（`split("&").sort().join("&")` + `decodeURIComponent`）、固定拼接串、MD5 输出大小写，以及是否存在平台分支的不同盐串。
4. 用控制台/哈希工具验证：把抓包请求去掉 `api_sign` 后的参数串按上述公式拼接并 MD5，结果应等于原请求中的 `api_sign`；验证通过即算法还原完成。
5. 编写 Burp Java 扩展（`IHttpListener`），在 `processHttpMessage` 中只处理 `toolFlag == TOOL_REPEATER && messageIsRequest`：解析请求参数，删除 `api_sign`，收集其余 `PARAM_URL`，排序拼接后重算 MD5，再用 `helpers.buildParameter(..., IParameter.PARAM_URL)` 加回并 `setRequest`。
6. 编译加载扩展，Repeater 中修改参数重放，观察扩展输出打印的新 `api_sign`；服务端不再返回签名错误（本例演示接口对被改请求返回 422/429 等业务响应而不是 sign invalid）。
7. 将同一逻辑交给 Intruder/Scanner 批量使用；若签名包含 `timestamp` 且服务端有时间窗，需在插件中先刷新该参数再计算。

## PoC

```java
// 自研 Burp 扩展核心：Repeater 请求先删旧 api_sign，再按 排序+固定盐 重算
@Override
public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
    if (toolFlag != IBurpExtenderCallbacks.TOOL_REPEATER || !messageIsRequest) return;

    IRequestInfo info = helpers.analyzeRequest(messageInfo);
    byte[] req = messageInfo.getRequest();
    StringBuilder data = new StringBuilder();

    for (IParameter p : info.getParameters()) {
        if (p.getType() != IParameter.PARAM_URL) continue;
        if ("api_sign".equals(p.getName())) {
            req = helpers.removeParameter(req, p);          // 关键：旧签名不能参与计算
        } else {
            data.append(p.getName()).append("=").append(p.getValue()).append("&");
        }
    }
    if (data.length() > 0) data.setLength(data.length() - 1);

    String[] args = data.toString().split("&");
    Arrays.sort(args);                                       // 与 JS sort() 对齐
    String sorted = String.join("&", args);
    String finalStr = APP_KEY + "Oic" + APP_PWD + "QeeeS99u3d" + sorted + APP_KEY + APP_PWD;
    String sign = md5Hex(finalStr);                          // 32 位小写

    req = helpers.addParameter(req, helpers.buildParameter("api_sign", sign, IParameter.PARAM_URL));
    messageInfo.setRequest(req);
}
```

```javascript
// 等价的还原结论（浏览器控制台验证）
var sorted = decodeURIComponent(paramsWithoutSign.split("&").sort().join("&"));
var sign = md5(app_key + "Oic" + app_pwd + "QeeeS99u3d" + sorted + app_key + app_pwd);
```

## 变体与关联

- **不写自研扩展的实现载体**：用 BurpCrypto ExecJs 复用前端 md5 函数见 [[tools-burp-burpcrypto-execjs-webpack-md5-function-extract-sign]]；用 SignMe 的 GraalVM JS 规则重算签名与时间戳见 [[tools-burp-signme-graalvm-js-rule-hash-sign-replay]]；运行时调用页面函数见 [[tools-burp-autodecoder-flask-sekiro-jsrpc-body-encrypt-decrypt]]。
- **签名位置变体**：签名在 Body/JSON 中时改遍历 `PARAM_JSON`；在 Header 中时用 `setHeader` 重写；同时覆盖多位置时需先全部剔除再统一计算。
- **算法变体**：排序后拼接、键值对拼接、只拼 key、大小写 MD5、HMAC-SHA256、带平台分支的两套盐（如本例 `AliJda1`/`Iddw2` 分支）都需在 JS 中逐一确认，不能按经验猜。
- **业务侧关联**：小程序同类签名复刻见 [[web-generic-auth-miniprogram-md5-charsort-sign-forgery]]；签名只保护部分 HTTP 方法/无时效的绕过见 [[web-generic-auth-api-signature-method-scope-replay-bypass]]。
- **边界**：若签名含服务端下发的动态 nonce 且一次性消费，单纯重算不够；若参数还参与设备指纹/风控，需结合实际校验结果调整。

## 检测与防御

- **服务端**：签名不应作为唯一信任边界，敏感操作仍需服务端鉴权与业务校验；签名密钥不要硬编码在客户端，改用服务端会话绑定的一次性挑战/动态密钥；签名覆盖方法、路径、Body、时间戳与 nonce，并校验时间窗与 nonce 一次性消费。
- **检测**：同一会话短时间出现大量签名合法但参数异常的请求（扫描器 payload、越权对象 ID）；同一 `api_sign` 被重复使用；`timestamp` 与服务器时间偏差大；客户端 UA 与业务场景不符（如桌面浏览器访问仅限微信的页面）。
- **客户端加固的边界**：混淆/白盒化只提高还原成本；只要算法与材料在客户端，攻击者就能复算，防护必须落在服务端授权与一次性挑战上。
