---
id: web-generic-csrf-client-side-js-input-forge-request
title: 客户端 CSRF——让页面 JS 用攻击者可控输入（URL fragment/postMessage/referrer 等）自行发出带 token 的状态变更请求
type: scenario
domain: web
path: web/generic/csrf
technique: client-side-csrf-js-input-forged-request
aliases:
- 客户端 CSRF
- Client-Side CSRF
- 前端 CSRF
- JS 输入源伪造请求
- location.hash 请求注入
- window.name 请求伪造
- postMessage 客户端 CSRF
tags:
- csrf
- javascript
- frontend
- url-fragment
- postmessage
- window-name
- referrer
- csrf-token-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V839
  verified_at: '2026-11-16T01:55:35+08:00'
  notes: 已对照原文全文与14张图核对：img/01 Listing 1（window.location.hash.substr(1) 作为 asyncRequest('POST', uri) endpoint 并自动附 X-CSRF-TOKEN、页面加载 dispatchEvent 触发）与卡一致；img/02 攻击流程、img/03 HPG/ERDDG 示意、img/12 12,701 可伪造请求/87 应用、img/13 按输入源统计、img/14 请求模板统计均与卡内数字一致；SuiteCRM/SugarCRM 115/38、Neos 8、Kibana 1、Modx 20、Odoo 1、Shopware 20、共 203 可利用请求/7 应用与原文一致。dedup 候选均为服务端 CSRF/SameSite 绕过卡，非同链。原文为论文式工具介绍，未给各应用 exploit 代码与组件版本，未设 affected_versions；卡内 PoC 为形态示意，未在真实应用复现
---

## 一句话结论

当页面 JavaScript 在加载或事件触发时读取攻击者可控的输入（URL fragment/查询串、window.name、document.referrer、postMessage、Web Storage、DOM 属性等），并直接用这些值拼出发往站点的 HTTP 请求时，攻击者诱导已登录受害者打开特制链接，就能让页面自己的 JS 携带会话 Cookie 和 anti-CSRF token 发出攻击者指定的状态变更请求——这是客户端 CSRF，传统服务端 CSRF token 与 SameSite 防护都挡不住。

## 原理

- 传统 CSRF 的防御假设是「服务端能区分请求是否由站点自身的 JS 发起」：anti-CSRF token 要靠同源脚本读取并附带，SameSite 阻止跨站请求携带 Cookie。客户端 CSRF 中，请求确实由目标站点的 JS 发出（同源、token 由 JS 自动附加），防御假设从根上不成立。
- 漏洞根因是前端存在「攻击者可控输入 → 出站请求」的数据流：JS 把 `location.hash`/`location.search`、`window.name`、`document.referrer`、`postMessage` 数据、`localStorage`/`sessionStorage`、DOM 属性等当成请求的 endpoint、路径、查询参数或请求体。
- 请求通常在页面加载阶段由注册的事件处理器自动发出（`addEventListener` + `dispatchEvent`，或初始化代码直接 fetch/XHR）。受害者只需打开恶意 URL 或访问攻击者页面，无需与目标站点交互。
- 危害不止状态变更：可控值若被写入 DOM 可形成客户端 XSS；若进入服务端 SQL 可形成 SQLi，而这些入口在直接构造请求时往往被 token/参数校验挡住。原论文在 106 个 Bitnami 应用中识别出 12,701 个可伪造请求、影响 87 个应用，并对 7 个应用构造出 203 个可利用请求（SuiteCRM/SugarCRM 用 hash 片段当请求 endpoint，可删除账号/联系人/任务；Neos 的 `moduleArguments` 可路由到任意内部模块；Kibana Timelion 查询注入；Modx 反射为客户端 XSS；Odoo 参数进入 SQL 形成 SQLi；Shopware 用 hash 片段映射请求路径与 body）。
- 哪些输入源可被攻击者控制取决于攻击者能力：URL fragment/query、window.name、referrer、postMessage 只需恶意链接/恶意页面；Web Storage 与 DOM 写入通常需要 XSS 或应用自身的写入功能；Cookie 需要网络层攻击者。

## 触发条件

- 前端 JS 存在从攻击者可控输入到 HTTP 请求的 data flow，且可控部分覆盖 endpoint/路径/查询参数/请求体中的至少一项；
- 请求在页面加载或受害者可被诱导触发的事件上发送；
- 受害者已登录目标站点，请求自动携带有效会话；
- 攻击者能向受害者提供恶意 URL（fragment/query 源）或控制恶意页面（referrer/postMessage/window.name 源）；
- 站点没有对请求目标/参数做服务端白名单与二次校验，或未阻止页面加载即发状态变更请求。

## 利用步骤

1. **找输入→请求链路**：阅读前端 JS 或做静态/动态污点分析，搜索 `location.hash`、`location.search`、`window.name`、`document.referrer`、`message` 事件、`localStorage` 等值流向 `fetch`/`XMLHttpRequest`/库封装的异步请求的代码；原论文用混合属性图（HPG）+ Cypher 查询做这件事，手工可按同样思路从输入源反向追踪。
2. **确认可达性**：检查请求是否在页面加载时执行（事件注册/自动 dispatch/初始化调用），并记录方法、目标 endpoint、字段与是否需要 token。
3. **标记测试**：在 URL fragment/查询参数中插入随机标记，加载页面抓包，看标记是否出现在请求的 URL/body/头中，确认可伪造。
4. **构造攻击输入**：URL 源直接拼恶意链接，例如把 endpoint 与参数编码进 fragment；postMessage 源写恶意页 `w = window.open(target); w.postMessage(payload, '*')`；window.name 源先设置 `w.name` 再导航到目标；referrer 源由攻击者页面链接到目标。
5. **诱导受害者**：发送链接或在恶意页中自动触发；页面 JS 以受害者会话发出请求，服务端执行状态变更。
6. **升级影响**：若可控值随后被写入 DOM，尝试客户端 XSS；若进入服务端 SQL/命令，尝试 SQLi/RCE；否则至少完成越权状态变更。

## PoC

无可直接复用的通用 PoC（原论文为检测工具与研究评估，未附各应用 exploit 代码）。漏洞形态示意：

```js
// 易受攻击的前端：页面加载时从 URL fragment 取 endpoint 与参数直接发请求
// token 由站点 JS 自动附带，服务端无法区分这是正常操作还是被诱导
const [endpoint, qs] = decodeURIComponent(location.hash.slice(1)).split('|');
fetch(endpoint + '?' + qs, {
  method: 'POST',
  credentials: 'include',
  headers: { 'X-CSRF-Token': window.csrfToken }
});
```

```text
攻击链接（受害者点击后由目标页面 JS 发出删除请求）：
https://victim.example/app#%2Fapi%2FdeleteAccount%7Cid%3D42

postMessage 变体：攻击者页面打开目标窗口后发送
w.postMessage({endpoint:"/api/deleteAccount", id:42}, "*")
```

## 变体与关联

- **输入源变体**：URL fragment/query（只需点击链接）、window.name（先设名再导航）、postMessage（目标窗口监听且不校验 origin）、document.referrer（恶意页跳转）、Web Storage/DOM（需 XSS 或应用写入能力）、Cookie（网络攻击者）。
- **影响变体**：状态变更（删除/修改业务对象）、客户端 XSS（数据进入 DOM）、SQLi（数据进入服务端查询）、内部模块路由（Neos 类）。
- **关联卡片**：`web-generic-csrf-missing-token-state-changing-endpoint` 等传统 CSRF 卡（服务端缺失 token 的经典场景）、`web-generic-csrf-samesite-strict-bypass-client-side-redirect` 与 `web-generic-csrf-samesite-lax-bypass-method-override`（SameSite 绕过；客户端 CSRF 则根本不依赖跨站请求）、`web-generic-xss-hash-route-param-jquery-html-sink`（同一类 URL 输入进入 DOM 的 XSS 场景）、`web-generic-xss-csp-dangling-markup-base-target-window-name-csrf`（window.name 参与 CSRF 的另一形式）。
- **边界**：endpoint/参数不来自攻击者输入、服务端对路由与参数做白名单、请求需要不可预测的一次性 nonce 且 JS 无法自动获取、输入在客户端被严格校验时才不成立；原论文的检测工具只负责发现候选，利用仍需人工确认。

## 检测与防御

- **服务端**：不要信任前端传来的 endpoint/参数；对所有状态变更接口做服务端授权与字段白名单校验；不能只依赖 anti-CSRF token（请求本身由同源 JS 发出时会携带）；对敏感操作增加二次确认/验证码/MFA。
- **前端**：禁止把 `location.hash`/`search`、`window.name`、`referrer`、`postMessage` 数据直接用作请求 URL 或参数；必须使用时做严格白名单与编码；不要页面加载即发状态变更请求；`postMessage` 监听校验 origin 与来源窗口。
- **检测**：静态分析输入源到请求 sink 的污点流（JAW/HPG、Semgrep 类规则）；动态爬取时在 URL 中插入标记并观察出站请求；监控请求 URL/参数与页面 URL 片段高度相关的异常；对客户端 CSRF 造成的越权操作做服务端审计。
