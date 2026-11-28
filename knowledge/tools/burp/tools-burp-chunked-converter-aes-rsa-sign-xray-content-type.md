---
id: tools-burp-chunked-converter-aes-rsa-sign-xray-content-type
title: 加密接口测试 Burp 插件：基于 chunked-coding-converter 的 Transfer.encoding 统一做 AES 加密 + RSA 私钥签名，xray 联动时按段切换 Content-Type
type: scenario
domain: tools
path: tools/burp
technique: burp-transfer-encoding-aes-rsa-sign-xray-content-type-switch
aliases:
- 接口加密自动化 Burp 插件
- data AES 加密 sign RSA 签名
- chunked-coding-converter 改插件
- burp1 xray burp2 加密接口扫描
- application/json 转 x-www-form-urlencoded
- Transfer.encoding 加解密钩子
tags:
- burp
- java-extension
- encryption
- aes
- rsa
- signature
- xray
- api-testing
- scanner
- proxy-chain
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V859
  verified_at: '2026-11-16T12:50:57+08:00'
  notes: 已对照原文10052全文与20图核对：demo 的 commonApplyDto→fastjson→AES(data)→RSA loadPemKey/sign(sign) 流程、chunked-coding-converter 的 Transfer.encoding 同时被右键 Encoding 与 processProxyMessage 调用、getPemKey 写死私钥、data=%s&sign=%s 与头部替换为 application/x-www-form-urlencoded、xray 需 application/json（img14/15）均一致；fastjson+MySQL_Fake_Server 部分按既有卡跳过正确。修正：原文仅在 burpsuite2 加载插件（burp1 用 Repeater 构造 application/json，上游 xray；不装插件），卡内原写 burp1（插件）、『插件→xray→插件』及先在 burp1 单独加密发送等表述已改为 burp1 不装插件、burp2 插件改表单并加密签名。dedup 首选 autoDecoder 两 Burp 方案为 related，非同链。
---

## 一句话结论

当接口要求 body 中 `data` 为 AES 加密后的 JSON、`sign` 为 RSA 私钥签名，且服务端只接受 `application/x-www-form-urlencoded` 时，可基于 chunked-coding-converter 的 `Transfer.encoding` 入口自研 Burp 插件，在请求发送前统一重算 data/sign（同一入口同时覆盖右键手动编码与 Proxy 自动编码）；要与 xray 联动做自动化扫描，还需要在 burp1→xray 段保持 `application/json` 让 xray 按 JSON 参数解析并注入，xray 之后的 burp2 再由插件改为 `application/x-www-form-urlencoded` 并加密签名发送。

## 原理

- **测试困境**：接口参数需签名又需加密，未加密直接提交返回解密失败；扫描器看不到可解析参数，无法自动注入测试。
- **方案选择**：写代理服务器在中间加解密，或写 Burp 插件在请求发出前自动加密。Burp 本身就是代理，只需处理请求数据，插件方案更轻。
- **从 demo 拿算法**：项目为 Maven/SpringBoot，源码中的客户端测试类演示了完整流程——接口参数对象 `commonApplyDto` 先 fastjson 序列化为 JSON 字符串，AES 加密后作为 `data` 参数值，再用本地 RSA 私钥（`loadPemKey` 读取 pem 文件）对数据签名作为 `sign` 参数值提交。仅需把这两个步骤在插件里复刻。
- **插件骨架**：以 chunked-coding-converter 源码为模板，其右键菜单 action 内部调用 `Transfer.encoding` 处理请求数据；该方法与 Proxy 代理事件走同一入口，因此改这一处即可同时支持手动改包与自动代理加密。把 demo 的加密/签名类搬进插件工程，新增 `getPemKey()` 把测试私钥写死，重建 body（参数值需做 URL 编码）。
- **xray 的 Content-Type 约束**：xray 只有看到 `Content-Type: application/json` 且 body 是 JSON 时才按 JSON 参数解析并注入；若是 `application/x-www-form-urlencoded`，它会把整段 JSON 当成一个 key 做 URL 编码、把 payload 填充成 value，服务端无法正常处理，等于没测到参数。因此在“burp1→xray→burp2→服务器”的链路里，burp1 用 Repeater 以 `application/json` 构造并提交 JSON 给 xray；xray 修改后的请求到 burp2 后，由 burp2 的插件在 `Transfer.encoding` 中完成 AES 加密与 RSA 签名，并把 Content-Type 改为 `application/x-www-form-urlencoded` 后发给服务器。插件代码通过遍历头部找到 Content-Type 后替换即可。
- **链路结果**：在 burp1 中手工构造测试数据包，流量经 xray 自动注入，burp2 负责还原成服务端认识的加密表单，实现手动+自动化测试。

## 触发条件

- 授权测试场景，已拿到 demo 源码或逆向出 AES/签名算法与密钥材料（本例为项目随附 demo 源码与 pem 私钥文件）。
- 目标接口要求 `data`（AES 密文）与 `sign`（RSA 签名）参数，且服务端按表单编码解析。
- 有 Burp（可跑两个实例/项目，或 burp1 手动 + burp2 自动）与 xray（可设置上游/下游代理）。

## 利用步骤

1. 审阅 demo 的 `pom.xml` 与客户端测试类，确认 JSON 序列化方式、AES 参数、RSA 私钥与签名算法。
2. 基于 chunked-coding-converter 源码改造：在 `Transfer.encoding` 中解析原始请求参数，重建 `data`（AES 加密 JSON）与 `sign`（RSA 签名），参数值 URL 编码。
3. 加入 Content-Type 处理：插件重算 data/sign 后把请求 Content-Type 替换为 `application/x-www-form-urlencoded`；burp1→xray 段则保持 `application/json` 让 xray 解析（见 PoC）。
4. 部署链路：浏览器/Repeater → burp1（仅用 Repeater 构造 `application/json` 请求并设上游 xray，不装插件）→ xray（上游指向 burp2）→ burp2（加载插件并勾选 Proxy 自动编码，直连目标）→ 服务器。
5. 在 burp1 中构造明文业务 JSON，交给 xray 自动扫描；观察 xray 是否按 JSON 参数注入，burp2 发出的密文是否能被服务端正常处理。

## PoC

插件核心逻辑示意（Java）：

```java
// Transfer.encoding 入口：手动右键编码与 Proxy 自动编码共用
byte[] encode(byte[] content, boolean isRequest) {
    if (!isRequest) return content;
    // 1) 取原始参数（业务 JSON / 表单）
    String json = extractJson(content);
    // 2) AES 加密 JSON -> data；RSA 私钥签名 -> sign
    String data = aesEncrypt(json, AES_KEY);
    String sign = rsaSign(json, getPemKey());   // 私钥写死，仅授权测试用
    // 3) 重建表单体，参数值 URL 编码
    String body = "data=" + urlEncode(data) + "&sign=" + urlEncode(sign);
    return body.getBytes(StandardCharsets.UTF_8);
}

// 头部处理：burp2 插件在重算 data/sign 后把 Content-Type 替换为表单
// （burp1→xray 段保持原始 application/json，让 xray 按 JSON 解析并注入）
void fixContentType(IHttpRequestResponse msg, String wantType) {
    for (String header : msg.getRequest().getHeaders()) {
        if (header.toLowerCase().startsWith("content-type:")) {
            replaceHeader(msg, header, "Content-Type: " + wantType);
        }
    }
}
```

验证要点：先不接 xray，用 burp2 插件单独加密发送确认服务端正常处理（未加密时返回解密失败）；再串联 xray，对比 Content-Type 改为表单时 xray 把整段 JSON 当 key、payload 变 value 的错误注入形态。

## 变体与关联

- 与 autoDecoder 方案的对比：[[tools-burp-autodecoder-xray-encrypted-body-adapter-scan]] 用两个 Burp + autoDecoder 处理 base64/自定义包装 body；本卡是自研 Java 插件，在发送前重算 AES+RSA 签名，适合签名参数每次变化的接口。
- 同为自研 Burp 扩展处理加密接口：[[tools-burp-segmented-md5-des-rsa-encryptdata-java-extension]]（MD5+DES+RSA 分段密文、IMessageEditorTab）、[[tools-burp-galaxy-jsrpc-auto-encrypt-decrypt-sign]]、[[tools-burp-burpy-pyro-python-auto-encrypt-decrypt]]。
- 变体：签名算法/密钥来自页面 JS 时，先按前端逆向流程提取（见 code-analysis/reverse 下前端 AES/RSA 相关卡）；xray 也可换其他上游扫描器，但同样受 Content-Type 解析约束。

## 检测与防御

- 服务端视角：接口加密与签名只能提高测试门槛，不能替代鉴权与参数校验；密钥/私钥绝不能下发到客户端或随 demo 交付（本例私钥即来自项目 demo，属于测试方获得的算法材料，真实泄露同样意味着接口可被任意重放/篡改）。
- 加强：服务端校验 Content-Type 与字段结构、签名一次性 nonce/时间戳防重放、密钥按环境隔离并定期轮换；对同一账号的高频参数变更做风控。
- 检测线索：同一来源短时间内大量 `data`/`sign` 结构请求、Content-Type 在不同代理段间被改写（网关日志中 application/json 与 x-www-form-urlencoded 混杂）、签名合法但参数呈扫描器 payload 特征（如注入语法的 JSON 值）。
- 红队侧注意：插件与私钥只用于授权测试并在结束后清理，避免私钥随插件源码扩散。
