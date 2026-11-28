---
id: web-generic-xss-kkcms-wx-api-echostr-empty-token-signature
title: KKCMS wx_api.php 微信回调 valid() 直出 echostr：TOKEN 为空时用 sha1('') 伪造签名触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: wechat-callback-echostr-empty-token-signature-reflected-xss
aliases:
- 微信回调 echostr XSS
- checkSignature sha1 空 TOKEN
- wx_api.php 反射型 XSS
- 微信接口签名伪造
- echostr 原样输出
tags:
- xss
- reflected-xss
- wechat
- signature
- php
- kkcms
- code-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
affected_versions: KKCMS v1.32（原文分析版本；原文未给出完整影响区间）
verification:
  verified_by: verifier-V825
  verified_at: '2026-11-15T17:47:27+08:00'
  notes: 已对照原文 content.md 与全部19图核对：原文 wx_api.php valid() 取 echostr 并在 checkSignature() 通过后直接 echo；checkSignature 对 [TOKEN,timestamp,nonce] sort+implode+sha1 与 signature == 比较；原文 payload 为 ?echostr=<script>alert(/wowowo/)</script>&signature=da39a3ee5e6b4b0d3255bfef95601890afd80709（空串 sha1），说明演示环境 TOKEN 为空——卡片据此标注『TOKEN 为空/已知』并以 medium confidence 呈现，属合理推断且已注明。img17-19 验证码爆破、其余 XSS/SQLi 图与本卡无关。版本按原文 KKCMS v1.32 标记并注明未给完整区间。dedup 无近邻，与 whir XXE 微信回调卡为不同 sink，成立。未验证点：未复现，TOKEN 为空为从签名值反推。
---

## 一句话结论

KKCMS v1.32 的 `wx_api.php` 微信回调入口 `valid()` 在 `checkSignature()` 返回 true 后把用户传入的 `echostr` 原样 `echo` 输出；`checkSignature()` 只是对 `[TOKEN, timestamp, nonce]` 排序拼接后做 `sha1` 并与请求 `signature` 比较，不做任何内容过滤。当站点未配置微信 TOKEN（为空）时，其签名退化为 `sha1('')`，攻击者只需带 `signature=da39a3ee5e6b4b0d3255bfef95601890afd80709`（空串 sha1）即可通过校验，把 `<script>` 放进 `echostr` 得到未授权反射型 XSS。

## 原理

- **入口逻辑**：`valid()` 取 `$_GET["echostr"]`，仅当 `checkSignature()` 为真时 `echo $echoStr; exit;`——输出前没有 HTML 编码或白名单。
- **签名算法**：`checkSignature()` 把 `TOKEN`、`$_GET["timestamp"]`、`$_GET["nonce"]` 放入数组，`sort($tmpArr, SORT_STRING)` 后 `implode`、`sha1`，与 `$_GET["signature"]` 用 `==` 比较；缺少 timestamp/nonce 时二者为 null，排序拼接后等价于空串。
- **空 TOKEN 退化**：微信公众平台接入时 TOKEN 由站长自定义；老 CMS 默认配置常留空。此时 `sha1(TOKEN . '' . '')` 就是 `sha1('')`，任何知道该事实的人都能本地计算签名，签名校验从“秘密校验”退化为公开常量。
- **为什么能 XSS**：`echostr` 在微信公众号接入流程中本应是随机数字串，但代码将其当作普通字符串直接回显；攻击者可在 URL 中放入 HTML/JS 并自带通过的签名，形成反射型 XSS（原文用 `<script>alert(/wowowo/)</script>` 弹窗验证）。
- **影响边界**：需要 `wx_api.php` 可从攻击者位置访问且 TOKEN 为空/已知；若 TOKEN 为强随机值且未泄露，普通攻击者无法自造签名，但 TOKEN 泄露（源码、配置、备份）时同样成立。

## 触发条件

- 目标为 KKCMS v1.32 或包含同样 `valid()/checkSignature()` 代码的微信回调入口。
- `wx_api.php` 在公网可达（微信回调通常面向公网）。
- 微信 TOKEN 未配置（空串）或已泄露；签名适用 `sha1(sort([TOKEN,timestamp,nonce]) implode)`。
- 用户能在浏览器/微信内打开构造的 URL（反射型 XSS 需要受害者访问）。

## 利用步骤

1. 访问 `wx_api.php?echostr=<script>alert(1)</script>`，观察是否直接回显（未通过签名时无输出）。
2. 计算空 TOKEN 签名：`sha1('')` = `da39a3ee5e6b4b0d3255bfef95601890afd80709`；若不放心可同时带上任意 `timestamp`/`nonce`，按 `sha1(implode(sort([TOKEN,ts,nonce])))` 重算（需要知道 TOKEN）。
3. 构造最终 URL：`/wx_api.php?echostr=<script>alert(/wowowo/)</script>&signature=da39a3ee5e6b4b0d3255bfef95601890afd80709`。
4. 诱导受害者访问；脚本在目标域下执行，可进一步窃取 Cookie、发起后台请求等。

## PoC

```http
GET /wx_api.php?echostr=<script>alert(/wowowo/)</script>&signature=da39a3ee5e6b4b0d3255bfef95601890afd80709 HTTP/1.1
Host: target
```

原文实测成功弹窗（签名值为空串 sha1，说明演示环境微信 TOKEN 为空）。

## 变体与关联

- 同类微信回调实现若把签名算法写成 `sha1(sort([TOKEN,timestamp,nonce]))`，在 TOKEN 已知/为空时均可离线计算签名；重点是找到签名校验后仍然回显用户输入的位置（`echostr`、XML 错误信息等）。
- 与 [[web-generic-xxe-whir-ezoffice-weixin-callback-xmlparse]] 的差异：那张卡是签名校验前解析 XML 导致 XXE，本卡是签名被绕过后的输出点 XSS。
- 微信公众号接入的 `signature` 校验属于“验证消息来源”，不能作为“输出安全”手段；`echostr` 等回显必须做 HTML 编码。

## 检测与防御

- 输出侧：对 `echostr` 等外部输入统一 HTML 实体编码（`htmlspecialchars`），不要直接 `echo`；微信接入只需回显纯数字 token，可按 `^[0-9]+$` 强校验。
- 签名侧：禁止空 TOKEN，配置强随机 TOKEN 并定期轮换；签名比较使用 `hash_equals` 防时序侧信道；不要把 TOKEN 提交到公开仓库/备份。
- 检测：监控 `/wx_api.php` 等回调入口带 `echostr` 含 HTML 标签的请求；WAF 拦截回调参数中的 `<script`、`onerror` 等特征。
