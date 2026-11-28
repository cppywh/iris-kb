---
id: defense-detection-behinder-v2-v3-v4-key-mechanism-traffic
title: 冰蝎 V2/V3/V4 流量特征与密钥机制演进：V2 动态 GET 协商 128 位密钥（响应定长 16）、V3 预共享 md5(密码) 前 16 位与 getKeyAndCookie 回退、V4 自定义加解密
type: scenario
domain: defense
path: defense/detection
technique: behinder-version-key-mechanism-traffic-fingerprint
aliases:
- 冰蝎版本识别
- Behinder V2 V3 V4 区别
- 冰蝎动态密钥协商
- 冰蝎预共享密钥
- getKeyAndCookie 特征
- 冰蝎流量特征
tags:
- defense
- detection
- traffic-analysis
- webshell
- behinder
- aes
- key-exchange
- fingerprint
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V788
  verified_at: '2026-11-14T22:35:10+08:00'
  notes: 已对照原文与9图逐图核对：01 V2 协商/加解密流程图；02 GET /shell.jsp?pass=818 旧 MSIE UA、Accept 固定、Set-Cookie、Content-Length 16、响应 a46c165a76641d16；03 POST application/octet-stream Base64 请求体+高熵响应；04 Utils.getKeyAndCookie 源码（getUrl+password+随机数）；05 V3 连接失败回退 GET /PHP/test.php?rebeyond=660（MSIE 10.0 UA）；06 V4 本地加密→远程解密/执行/加密→本地解密流程图；07 V4 default_aes 协议编辑器 Encrypt/Decrypt 源码（key e45e329feb5d925b、Base64 反射兼容）；08 V3 POST 流量（Mac Firefox UA、Accept application/json、Referer、Base64 体）；09 UTS 检测架构（旁路解析/检测引擎/多维特征/模型训练）。已修正卡内 V2 Accept 字符串漏写：补全为 text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2（原文与图02一致）。未验证点：V2 定长 16 与 9068 Content-Length 为原文/截图样本观察，未复跑；原文未标注受影响版本（工具版本演进分析），affected_versions 留空；frontmatter 无 sources/source_url。dedup 近邻为 4.0 指纹、JA3 与各取证解密卡，均非同一版本演进清单；dup-scan 无涉及本卡 pair。
---

## 一句话结论

冰蝎三代客户端的密钥机制决定了可区分的流量特征：V2 首次连接用单参数 GET（如 `?pass=818`）向服务端申请动态 128 位密钥，响应体定长 16 字符并写入 session，后续 POST 为 AES+Base64 密文；V3 去掉协商改为预共享密钥 `md5(密码)[0:16]`，但连接失败时会经 `Utils#getKeyAndCookie` 发 `?<密码>=<随机数>` 的 GET 兼容 V2 马，构成回退特征；V4 允许生成马时自定义加解密算法，默认 AES 时流量与 V2/V3 相似。

## 原理

- **V2 动态协商**：客户端首次连接只发一个 key-value 参数的 GET（如 `/shell.jsp?pass=818`），服务端随机生成 128 位密钥回显（图中响应体 `a46c165a76641d16`，Content-Length 16）并写入 session；之后客户端把二进制 payload 用该密钥 AES 加密再 Base64，POST 给服务端，服务端解密执行后把结果加密返回。HTTP 表现为：GET 响应定长 16、POST 请求体 Base64、`Content-Type: application/octet-stream`、响应体为二进制（但 Content-Type 可能仍是 text/html）。
- **V2 其他指纹**：GET 的 Accept 为固定旧式 `text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2`；客户端内置十余种老 UA 每次连接随机选择；JSP 马短命令 POST 的 Content-Length 常约 9068；服务端动态解析二进制 class、客户端用 ASM 参数化 payload 类。
- **V3 预共享密钥**：移除动态密钥协商，密钥直接由连接密码派生：`md5("admin")[0:16]` 之类（文章示例），全程无明文密钥交互；其余特征与 V2 类似（旧 UA 池、POST Base64、单参数 GET）。
- **V3 回退特征**：`ShellService#doConnect` 首次连接失败时会调用 `Utils#getKeyAndCookie` 发 GET 协商密钥（图中 `/PHP/test.php?rebeyond=660`），用于兼容 V2 版本 webshell——高级别 V3 客户端仍可能出现一次 V2 式 GET，这是版本判定的重要旁路。
- **V4 自定义算法**：生成服务端马时可选择加密协议（`default_aes` 等），客户端用所选算法加密 payload、服务端解密执行并加密结果返回；默认 AES 时与 V2/V3 流量相似，自定义协议（换算法/编码/外壳）后头部与密文特征变化，需按关联的魔改卡分析。
- **检测侧意义**：安全设备（如图中某盟 UTS）对加密流量做旁路解析与多维特征（流特征、包长、时间间隔、字节分布、套件信息）建模；人工研判时可先用「有无密钥协商 GET + GET 响应长度是否恒 16 + 密码派生密钥能否解密」三步区分冰蝎版本。

## 触发条件

- 蓝队/NTA/流量分析场景，可获取 HTTP 层流量（HTTPS 需解密或旁路解析）。
- 攻击者使用未深度魔改的冰蝎 V2/V3/V4 客户端与对应马。
- 需要先判定版本再选择解密方式（PHP 默认 key、JSP md5(密码) 前 16 位等）。

## 利用步骤（检测流程）

1. 全流量中筛出对同一脚本路径的 GET+POST 组合；检查 GET 是否只有一个 key-value 参数（`?pass=xxx`、`?rebeyond=660` 等）。
2. 若 GET 响应体长度为 16 且内容为十六进制密钥形态（V2 协商），记录该值作为后续解密 AES 密钥的候选；同时检查响应是否 Set-Cookie 建立 session。
3. 查看后续 POST：请求体是否 Base64、Content-Type 是否 `application/octet-stream`、响应是否高熵；JSP 短命令 Content-Length 接近 9068 时进一步指向 V2。
4. 若没有协商 GET，尝试用连接密码 `md5(password)[0:16]` 作为 AES 密钥解密 POST（V3 特征）；能解出 `func|params` 即确认 V3。
5. 若密钥随马/自定义协议而变、请求/响应结构不符合默认 AES，判定为 V4 自定义协议，转关联解密/魔改卡处理。
6. 用关联卡按马类型解密历史流量，还原命令执行与文件操作范围。

## PoC

```http
# V2 密钥协商（响应定长 16）
GET /shell.jsp?pass=818 HTTP/1.1
User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)
Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2

HTTP/1.1 200
Set-Cookie: JSESSIONID=...
Content-Length: 16

a46c165a76641d16
```

```http
# V2/V3 加密 POST（Base64 请求体 + application/octet-stream）
POST /shell.jsp HTTP/1.1
Content-Type: application/octet-stream
Cookie: JSESSIONID=...

YpTc7jav2UynmH0y2Sq/YO5wjo0y8fUGyl1ed9HNLMAgMb9wg9iTvwt+FCEX...
```

```http
# V3 getKeyAndCookie 回退（连接失败时的协商特征）
GET /PHP/test.php?rebeyond=660 HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2)
```

```text
# 预期：按「协商 GET 定长 16 → V2；无协商、md5(密码)[0:16] 可解 → V3；自定义算法 → V4」判定版本
```

## 变体与关联

- 关联：[[defense-detection-behinder40-client-traffic-fingerprint]]（4.0 头部/UA/大包指纹）、[[defense-forensics-behinder-php-default-key-aes-ecb-traffic-decode]]、[[defense-forensics-behinder-php-webshell-traffic-decrypt]]、[[defense-forensics-behinder-jsp-md5-password-key-traffic-decrypt]]、[[defense-forensics-behinder-jsp-static-key-password-extraction]]（按版本/马类型解密）。
- 变体：[[pentest-c2-behinder4-custom-protocol-encoding-transport-evasion]]（V4 自定义加密/编码/业务外壳魔改后指纹失效）。
- 边界：HTTPS 未解密、经 CDN/WAF 改写头部、客户端改写 UA/协议后，版本判定需依赖密钥协商与解密结果；V2 的定长 16 也可能被定制客户端改变。

## 检测与防御

- 检测：单参数 GET + 响应定长 16 + 后续同路径 Base64 POST 组合告警；`application/octet-stream` 请求体却带浏览器 UA；连接失败时出现 `?<password>=<随机数>` 的 GET。
- 防御：上传目录禁止脚本执行、禁用危险函数；WAF 对加密 webshell 的 GET 协商/定长响应与高频 POST 建模；保留 pcap 与马文件以便按版本解密取证。
