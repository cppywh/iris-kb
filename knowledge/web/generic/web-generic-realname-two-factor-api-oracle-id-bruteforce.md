---
id: web-generic-realname-two-factor-api-oracle-id-bruteforce
title: 实名二要素验证接口无频控：前端校验改包绕过，按返回差异爆破身份证号后四位并消耗付费额度
type: scenario
domain: web
path: web/generic
technique: realname-two-factor-verification-oracle-id-bruteforce
aliases:
- 实名认证接口爆破
- 身份证二要素验证
- 不受限制的资源调用
- 身份证后四位爆破
- 前端身份证校验绕过
- 实名核验 oracle
- 付费 API 滥用
tags:
- web
- business-logic
- identity-verification
- brute-force
- pii
- resource-abuse
- api-security
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V854
  verified_at: '2026-11-16T10:20:19+08:00'
  notes: 已对照原文与10图核对：图1收货人实名表单、图2前端身份证校验错误、图3 idcheck 地区码/18位/生日/加权mod11 校验位源码、图4 console 返回 false、图5改包后请求、图6失败响应 result:1001 且 msg 为 Unicode「身份证格式不正确！」（原文正文称“身份证验证错误”，已按图6精确化卡内表述）、图7公安部接口→厂商/直系应用流程图、图8/9二要素 API 搜索与约0.18元/次价格、图10 Intruder 9000 请求中payload 3635 唯一长度1851且 resultCode=000000 成功。卡中前端校验、oracle、付费消耗三条主线与原文一致。原文未标注组件/系统版本，未设 affected_versions。dedup 候选为 PII 枚举/找回密码等不同链；dup-scan 无 pair。未执行文中爆破。
---

## 一句话结论

云服务开通/收货信息等页面要求填写姓名与身份证号，前端 JS 只做正则与校验位验证，抓一个合法请求改包即可直达后端；后端把姓名+身份证号交给第三方「实名二要素」付费核验接口且没有频率限制，固定姓名与前 14 位、遍历后四位即可用返回长度/结果码差异爆出正确身份证号（原文 Burp Intruder 9000 次请求，唯一长度 1851 且 `resultCode=000000`），同时每次调用都在消耗厂商的付费额度。

## 原理

- **前端校验可绕**：页面 JS 的 `idcheck` 对身份证做地区码、18 位格式、出生日期与校验位计算（加权求和 mod 11），不通过返回 `false` 并阻止提交，因此浏览器里看不到请求。先填一个真实合法的身份证号让前端通过并抓到数据包，再把身份证号改成任意值重放，就绕过了前端校验、直接面对后端逻辑。
- **后端确实做实名核验**：改包后后端返回失败结果（图 6 为 `result:1001`，`msg` 是 Unicode 编码的「身份证格式不正确！」，原文正文概括为「身份证验证错误」），说明服务端会把姓名+身份证号送第三方核验，而不是只做前端格式判断。
- **付费核验链路**：开发者/企业不能直接调用公安部开放接口，而是经腾讯、百度、阿里等厂商转接；二要素（姓名+身份证）每次核验按次计费（原文截图约 0.18 元/次），厂商成本与调用次数成正比。
- **Oracle 与爆破**：攻击者已知姓名与身份证前 14 位（地区、出生日期、顺序码前缀）时，后四位只有 0000-9999；每次请求让后端调用一次核验，正确身份证返回成功结果（`resultCode=000000`、`resultMsg=成功`、响应体更长），错误返回统一失败消息，响应长度/结果码构成布尔/长度 oracle，遍历即可确定完整号码。
- **为什么是业务逻辑漏洞**：接口没有验证码、没有频率限制、没有按用户/IP/设备的配额，也没有要求被核验身份必须是当前登录用户本人；安全边界只在前端 JS 与「每次调用要花钱」这一业务约束上，攻击者可以把厂商的付费能力当作免费的身份证核验服务使用。
- **影响**：确认/补全他人身份证号（隐私与社工）、批量消耗厂商付费额度；同类的短信验证码、活体检测等按次计费能力也可能被同样滥用。

## 触发条件

- 目标存在实名二要素（姓名+身份证）核验接口，且被前端页面调用。
- 后端核验失败/成功返回可区分的响应（长度、结果码、文案），且无频率限制、验证码或按用户配额。
- 攻击者已知目标姓名与身份证前 14 位左右（来自数据泄露、社工、内部信息等）。
- 请求可重放（会话/签名不过期，或能正常获取会话）。

## 利用步骤

1. 在实名页面填写真实合法姓名与身份证号，通过前端校验并抓取提交请求，记录 URL、Cookie、JSON 字段（姓名、身份证、手机号等）。
2. 将身份证号改为一个不存在的值（如改动校验位），重放确认后端返回失败结果（如 `result:1001`），证明服务端核验存在且可被外部触发。
3. 固定姓名与前 14 位，把身份证后四位设为变量，用 Burp Intruder 或脚本遍历 0000-9999；按响应长度、`resultCode`、`resultMsg` 差异筛选命中项。
4. 命中后得到完整身份证号；若响应无差异，可按时间、错误码或二次核验结果调整 oracle。
5. 控制请求速率或并发以规避风控；停止后清理测试数据。攻击会持续消耗目标厂商的付费额度，测试时应注意授权与影响。

## PoC

```http
POST /api/order/verify HTTP/1.1
Host: target
Cookie: JSESSIONID=<session>
Content-Type: application/json

{"name":"张三","cip":"11010119900101123X","phone":"19999999999"}
```

```text
错误身份证（改校验位）：后端返回失败结果 result:1001，msg 为 Unicode 编码的「身份证格式不正确！」
（原文正文概括为“身份证验证错误”）

正确身份证（Intruder 命中）：响应长度唯一（1851，其余 1824），结果码为成功
{"resultCode":"000000","resultMsg":"成功","orderNoExt":"...","spNo":"...","userId":"..."}
```

请求字段名按目标实际抓包为准，上例只保留姓名/身份证/手机号三个核心字段。

```python
# 后四位遍历骨架
import requests
base = "1101011990010112"          # 已知前 14 位
for i in range(10000):
    cip = base + f"{i:04d}"
    r = requests.post(url, json={"name": name, "cip": cip, "phone": phone},
                      headers=headers, timeout=10)
    if len(r.content) > 1800 or '"resultCode":"000000"' in r.text:
        print("hit", cip)
        break
```

## 变体与关联

- 短信验证码发送、活体检测、运营商三要素等按次计费接口同样存在「无频控 → 被当作免费核验服务」的问题，见 [[web-generic-auth-sms-bombing-rate-limit-bypass]]、[[web-generic-auth-face-liveness-background-replace-base64]]。
- 已知部分身份证信息时的推断利用：[[pentest-initial-access-edu-sso-default-password-partial-idcard-inference]]（默认口令 + 部分身份证推断），本卡是把「核验接口」本身当作 oracle。
- 同属业务逻辑/资源滥用：[[web-generic-account-deletion-new-user-benefit-reuse]]、[[web-generic-client-side-score-trust]]；本卡的特点是前端校验 + 付费第三方核验 + 响应差异爆破三者组合。
- 边界：若接口有验证码、单用户配额、风控或返回统一文案/固定长度，则 oracle 失效；若前 14 位未知，搜索空间过大，通常需要先通过其他泄露补齐。

## 检测与防御

- **服务端**：不要把第三方核验能力暴露给任意请求；要求被核验人身份与当前登录用户绑定，或仅在订单/实名流程的特定状态下允许一次核验；按用户/设备/IP/身份证维度做配额与频控，加入验证码与风控。
- **返回侧**：成功/失败使用统一格式与固定长度，避免响应差异；失败原因不要区分「格式错误」「不一致」「号码不存在」。
- **成本侧**：为付费核验 API 设置日调用上限与告警，异常量级自动熔断；与业务订单量做对账。
- **检测**：同一姓名/前 14 位在短时间内出现大量后四位变化请求；同一会话/IP 高并发调用实名接口；响应中成功结果集中在某个后四位；Console/前端日志中出现绕过校验的改包行为。
- **响应**：确认攻击后限制会话、回溯被核验的身份证范围并通知影响用户，评估付费 API 消耗与合规影响。
