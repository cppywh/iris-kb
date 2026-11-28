---
id: web-generic-auth-sso-no-captcha-employee-id-pattern-bruteforce
title: SSO 统一登录口无验证码：按泄露的工号规则构造字典爆破高权限账号，一次登录打通全部接入系统
type: scenario
domain: web
path: web/generic/auth
technique: sso-no-captcha-employee-id-pattern-bruteforce
aliases:
- SSO 爆破
- 统一登录弱口令
- 工号规则字典
- 单点登录口令猜解
- 内网统一认证爆破
tags:
- sso
- weak-password
- bruteforce
- account-format
- credential
- initial-access
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V736
  verified_at: '2026-11-14T06:49:33+08:00'
  notes: 已对照原文与图03/04核对：图03 为内部工号列表（工号列，值打码），图04 为 SSO 应用门户（基础应用/协同/人事/行政/供应链等多系统接入），支撑『工号规则来自内部页面、SSO 一次认证贯通全部接入系统』；原文明确『用 sso 统一登录、没有验证码、爆出来几个权限比较高的账号』，卡内流程（GitHub 泄露口令先进入→获知工号规则→回头爆破 SSO）与其一致。原文未给登录请求包、工具参数与命中响应，卡内 PoC 为通用示意并标注需按实际接口调整，confidence=low 合理。affected_versions 原文未标版本，留空正确。dedup：CAS 初始口令=账号卡（base64 端点+帮助文档泄露）与 captcha-OCR 系列均为不同入口/机制，非同链。未对任何目标发起爆破。frontmatter 无 sources/source_url（全库惯例）。
---

## 一句话结论

企业 SSO 统一登录门户把全部业务系统收口为一次认证，一旦登录口没有验证码与有效锁定，且内网页面或泄露数据能归纳出工号命名规则，就可以用工号字典直接爆破；命中高权限账号后无需再逐个攻破子系统，SSO 身份本身就是进入所有接入应用（原文为 jeecg）的通用钥匙。

## 原理

- **SSO 的架构价值即攻击价值**：用户一次口令获得所有接入系统的信任票据，攻破 SSO 等价于同时获得全部下游系统的登录能力，不需要每个系统各打一个洞。
- **无验证码 + 无锁定使在线爆破可行**：登录接口只校验用户名口令、没有图形验证码、失败次数限制或验证码只在连续失败后由前端弹出，自动化工具就能持续尝试。
- **账号规则决定字典质量**：企业内部页面（通讯录、组织架构、工号列表）常直接展示连续工号；工号多为固定前缀加递增序号或年份，结合初始口令规律（口令等于工号、工号加年份、默认口令）可把尝试空间压得很小。
- 原文的路径是“先小口进入、再扩大”：先利用 GitHub 公开项目泄露的账号口令进入内部系统，从内部页面获知工号规则后再回头对 SSO 爆破，成功跑出多个高权限账号。

## 触发条件

- SSO 登录端点无验证码、无锁定/限速，或限速可被绕过（原文明确“没有验证码”）。
- 能获得工号/账号命名规则（内部页面、GitHub 泄露、招聘信息等）。
- 口令分布存在规律（弱口令、初始口令、跨系统复用）。

## 利用步骤

1. 确认 SSO 登录入口与真实认证接口（页面跳转与抓包）。
2. 收集账号规则：内部通讯录、工号列表（原文截图为工号列）、GitHub/代码库泄露的账号样例。
3. 构造字典：工号全量或区间，配合常见弱口令与工号派生口令。
4. 用 Burp Intruder/ffuf 对登录接口批量尝试，按响应长度、状态码、跳转与 Set-Cookie 区分成功。
5. 命中后登录 SSO，逐个进入接入系统；原文随后用这些高权限账号进入 jeecg 并继续 getshell。

## PoC

原文未给出登录请求包、工具参数与命中响应，无完整 PoC。通用最小流程（字段名与加密方式需按目标实际接口调整）：

```bash
# 账号×口令 Pitchfork 爆破示意
ffuf -u https://sso.example.com/login -X POST \
  -d 'username=FUZZ1&password=FUZZ2' \
  -w employee_ids.txt:FUZZ1 -w passwords.txt:FUZZ2 \
  -fr '密码错误|invalid|验证码'
```

## 变体与关联

- 口令喷洒（一个口令试多个工号）比纵向暴力（一个工号试多个口令）更不易触发锁定。
- 已有泄露口令可先撞库，再转向规则爆破，成本更低。
- 与 `web-generic-auth-default-password-account-format-cas-bruteforce`（帮助文档泄露账号格式、初始口令等于账号、CAS 端点无锁定）同属“账号规则 + 登录口防护缺失”思路，差异在入口为 SSO 门户、账号规则来自内网工号列表、落点是多系统通用的高权限身份。
- SSO 账号到手后，下游系统可按各自组件漏洞继续利用（本篇为 jeecg 上传）。

## 检测与防御

- SSO 登录增加验证码、设备指纹与风险评分，启用失败锁定与 IP 限速。
- 初始口令强制首次改密，禁止工号、生日等可推导口令。
- 内部通讯录、组织架构页面做权限控制，避免批量导出工号。
- 监控同一 IP/UA 对多账号的低频失败尝试与失败分布。
