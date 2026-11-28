---
id: web-generic-auth-jizhicms-captcha-session-key-name-member-bypass
title: 极致CMS 验证码接口可控 session 键名：把验证码写进 member 键，isset($_SESSION[member]) 即判定前台会员已登录
type: scenario
domain: web
path: web/generic/auth
technique: jizhicms-captcha-session-key-name-member-login-bypass
aliases:
- 极致CMS 登录绕过
- 验证码 session 键名注入
- member session 伪造
- islogin 绕过
tags:
- php
- jizhicms
- session
- auth-bypass
- captcha
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V845
  verified_at: '2026-11-16T05:07:07+08:00'
  notes: 已对照原文核对：会员 CommonController 仅 if(isset($_SESSION['member'])){ $this->islogin=true } 弱判定（img36 二维码可见）；原文正文明确『通过验证码可以自定义存储 session 的键名』『此处的传入值可以自定义 session 的键名』，并说明由此绕过留言 SQL 注入的登录限制。验证码模块代码与参数位于 xzfile 外链图（19 张未随 tmp 下载），参数名未能逐行核对，卡片已标 confidence medium 并写明以目标源码为准。affected_versions 未设置（原文无版本区间）。dedup 复核：唯一 duplicate 为自身 self-match；captcha-unset 空值卡(0.893)、eyoucms token 会话名卡(0.881)、禅道 captcha 任意键写 session 卡(0.857) 均不同 CMS/不同后续链。
---

## 一句话结论

极致CMS 的验证码生成接口（Imagecode）允许请求方指定验证码写入 `$_SESSION` 时使用的键名，而前台会员控制器 CommonController 只用 `isset($_SESSION['member'])` 判断是否登录并置 `islogin=true`，因此请求验证码时把键名指定为 `member`，即可凭空获得会员登录态，绕过留言 SQL 注入等前台功能要求的登录限制。

## 原理

- **鉴权判定过弱**：会员侧 CommonController 的 `_init()` 里 `if(isset($_SESSION['member'])) { $this->islogin = true; ... }`，只检查键是否存在，不校验内容结构、来源或签名。
- **键名可控**：验证码模块生成验证码时把验证码值写入 session，写入用的键名来自请求参数（文章追踪 `Imagecode` 确认「传入值可以自定义 session 的键名」），而不是服务端固定的键名。
- **组合后果**：攻击者请求验证码接口并指定键名 `member`，`$_SESSION['member']` 被写入（值是验证码字符串而非合法会员数组），`isset` 依然为真，`islogin` 被置真；后续依赖 `islogin` 的留言提交等逻辑即被放行。若业务直接用 `$_SESSION['member']['id']` 等数组下标，会因值类型不符产生警告/空值，但登录判定这一关已经通过（文章用它来打通未登录即可触发的前台 SQL 注入）。
- **为什么算绕过而非普通验证码缺陷**：验证码本应只影响「当前这一次验证码校验」，不应成为任意 session 键的写入口；键名可控把「写验证码」升级成「写任意 session 键」。

## 触发条件

- 目标为极致CMS，前台会员登录态检查采用 `isset($_SESSION['member'])` 类弱判定。
- 验证码生成接口对键名参数不做白名单/固定化处理（文章所述版本如此）。
- 需要访问的前台功能（如留言提交）只依赖 `islogin`，不额外校验 session 中的会员对象字段。

## 利用步骤

1. 找到前台验证码接口（Imagecode），确认其接受自定义 session 键名的参数（文章在该处截图说明，具体参数名以目标源码为准）。
2. 将该参数设为 `member` 并请求验证码，使 `$_SESSION['member']` 被写入任意验证码值。
3. 携带同一 PHPSESSID 访问需要会员登录态的接口（如 `/comment/index.html`），CommonController 判定 `islogin=true`，请求被放行。
4. 配合留言 INSERT 注入等前台漏洞完成后续利用。

## PoC

无原文原始请求（验证码接口代码与参数在文章外链图片中，未随正文提供）。复现思路：

```http
GET /Login/Imagecode.html?<键名参数>=member HTTP/1.1
Host: target
Cookie: PHPSESSID=<任意未登录会话>
```

随后用同一 Cookie 访问受保护接口，观察是否不再跳转登录。

## 变体与关联

- 与本库「验证码 session 未初始化/空值绕过」卡不同：那张是校验逻辑对空 session 放行；本卡是验证码模块提供了任意 session 键写入能力，再命中弱 `isset` 判定。
- 与留言 INSERT 注入卡直接串联：注入要求会员登录态，本卡负责提供该状态。

## 检测与防御

- 修复：验证码写入 session 使用服务端固定键名；会员鉴权改为校验 session 中完整会员对象（id/签名/服务端存储），不要只看 `isset`。
- 检测：审计所有「请求参数决定 session 键名」的入口；监控同一会话先请求验证码、随即访问会员接口的异常序列。

## 局限与不确定性

- 文章的验证码模块代码截图是外链图片，未包含在本地图片集中；具体参数名与写入代码未能逐行核对，机制依据正文描述，confidence medium。
