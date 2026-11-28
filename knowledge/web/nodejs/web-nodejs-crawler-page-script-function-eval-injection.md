---
id: web-nodejs-crawler-page-script-function-eval-injection
title: RSS/采集爬虫把被爬页面 script 内容当 JS 执行：id 路径穿越扩大抓取面 + fromCharCode 绕过引号编码的存储型 Node RCE
type: scenario
domain: web
path: web/nodejs
technique: crawler-page-script-function-eval-injection
aliases:
- RSSHub 爬虫 JS 执行注入
- 采集服务 eval 页面脚本
- 文章内容注入 Function RCE
- 爬虫 id 目录穿越
- String.fromCharCode 绕过实体编码
tags:
- nodejs
- rce
- code-injection
- crawler
- ssrf
- path-traversal
- eval
cve:
- CVE-2021-21278
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
affected_versions: RSSHub e8beb40 及之前（官方修复于 711c430）
verification:
  verified_by: verifier-V861
  verified_at: '2026-11-16T12:59:33+08:00'
  notes: 已对照原文全文与图 12-18 核对：图 12 GHSA-pgjj-866w-fc5c/CVE-2021-21278 明确 Affected e8beb40 or before、Patched 711c430，卡片 cve/affected_versions 一致；图 14 node Function(body.match(/var passage = \{.*\};/))、图 13 GetRss curl 拼接 id、图 15 Rssinfo script var passage 输出、图 16 fromCharCode payload、图 17 article.show.php?id=2、图 18 root 反弹 shell 均与卡片一致。已核对：卡片思路为 CTF RssblogV2.0 复现，非 RSSHub 原始路由，CVE/版本按出题通告归属标注。dedup 唯一 duplicate 为自身 exact self-match，dup-scan 无 pair
---

## 一句话结论

RSS 聚合/采集类服务抓取目标页面后，若把页面 script 中的 `var passage = {...}` 之类内容取出并用 `Function`/`eval` 求值，攻击者只要让自己的内容被爬到（站内文章、可控页面），在标题/正文中闭合原有对象字面量即可注入 `global.process.mainModule.require('child_process').exec(...)`，在 Node 服务端执行命令；当爬虫抓取 URL 由 id 直接拼接时，用 `../../` 目录穿越能把抓取目标从固定的 RSS 接口扩大到整站任意页面，从而把攻击者可控的文章页喂给执行点，构成存储型 RCE。

## 原理

- **危险 sink**：采集服务的目的是从页面提取结构化数据，实现上常把页面里的 JS 对象赋值片段（如 `var passage = {...}`）直接交给 `eval`/`Function` 求值，等价于把「被爬页面内容」当代码执行。
- **攻击者可控内容**：只要攻击者能在被抓取的站点上发布内容（博客文章、评论、个人资料等），或在任意域名上放页面，就能控制进入 `Function` 的字符串。构造 `}` 闭合原对象字面量后追加表达式，即可在该 Node 进程上下文中执行任意 JS；经 `global.process.mainModule.require('child_process')` 取到子进程模块后 `exec` 反弹 shell。
- **为什么要目录穿越**：很多采集功能的抓取地址是 `http://localhost/<固定接口>/` 与用户传入的 `id` 直接拼接。若 `id` 不做规范化，传入 `../../article.show.php?id=2` 会被 URL 解析器归一化为站内其它页面（如攻击者刚发布的文章详情页），于是「只能抓取 RSS 接口」的限制被绕过，攻击者无需控制外部站点即可把 payload 送进执行点。参数需要按解码层数编码（浏览器一层 + 后端 `curl_exec` 一层，共两次 URL 编码），否则 `../` 会在到达后端前被消解。
- **为什么用 fromCharCode**：内容发布系统通常做 XSS 防护，把单/双引号做 HTML 实体编码，payload 无法直接写字符串字面量。`String.fromCharCode(99,104,...)` 构造出 `child_process`、命令等字符串，完全避开引号字符即可绕过。
- 该模式对应 RSSHub 官方安全公告 GHSA-pgjj-866w-fc5c（CVE-2021-21278，Risk of code injection）：部分路由使用 `eval`/`Function` 处理抓取页面内容，可被目标站点用不安全代码注入；官方修复为移除问题路由并加 `no-new-func` lint 规则。属于采集/爬虫类服务的通用设计缺陷。

## 触发条件

- 应用存在 RSS 聚合/页面采集功能，且对抓取页面中的脚本片段使用 `eval`/`Function` 执行（而非 `JSON.parse` 等安全解析）。
- 攻击者能控制被爬取页面的内容：可直接在目标站发布文章，或通过 URL 拼接目录穿越把抓取目标指向可控页面。
- 抓取 URL 由用户输入拼接且未过滤 `../`（实现穿越扩大抓取面的前提）。
- Node 运行时中执行上下文可达 `process`/`require`（如 `global.process.mainModule.require`），或代码本身已引入 child_process。

## 利用步骤

1. 确认采集/爬虫功能：请求入口如 `GET /GetRss/index.php?...`，观察其抓取的内网服务与固定 URL 前缀。
2. 在站内发布文章，标题或正文构造 payload：闭合原 JS 对象并在其中执行 `child_process.exec`，字符串统一用 `String.fromCharCode` 拼接。
3. 记录该文章的访问路径（如 `/article.show.php?id=2`）。
4. 构造爬虫参数，用 `../../` 从固定接口跳出到文章页，并对整串做双重 URL 编码后请求采集接口。
5. 在公网监听反连端口，确认收到 shell；后续可复用同一文章与穿越参数反复触发（存储型）。

## PoC

文章正文中的 payload（概念形式）：

```js
var passage = {1:global.process.mainModule.require(String.fromCharCode(99,104,105,108,100,95,112,114,111,99,101,115,115)).exec(String.fromCharCode(/* 命令字符码 */))};
```

触发采集（双重编码，示意）：

```
GET /GetRss/index.php/%252e%252e%252f%252e%252e%252f%2561%2572%2574%2569%2563%256c%2565%252e%2573%2568%256f%2577%252e%2570%2568%2570%253f%2569%2564%253d%2532
```

## 变体与关联

- **直接参数注入**：若采集接口把解析表达式作为参数（如 `new Function('data', parseData)`），攻击者无需发布内容，直接传代码即可，与 [[web-nodejs-chancms-gather-new-function-code-injection]] 同类 sink、不同投递路径。
- **其他投递面**：评论区、用户昵称、RSS feed 内容、外部页面；抓取地址不拼接 id 时可直接用外网页面承载 payload。
- **编码绕过**：除 `fromCharCode` 外，还可用 `\u` 转义、`atob`、模板字符串等规避引号与关键字过滤。
- 关联：[[web-nodejs-ssti-squirrelly-defaultfilter-code-injection]] 等模板注入卡（同属服务端把数据当代码执行的家族）。

## 检测与防御

- **检测**：代码审计搜索 `eval(`、`new Function(` 且参数来自抓取页面的位置；抓取/采集请求参数中出现 `../`、`%2e%2e`、双重编码；文章内容中出现 `String.fromCharCode`、`require(`、`child_process`、`process.mainModule`；Node 进程派生子进程连接外网。
- **防御**：禁止对抓取内容 eval；改用 `JSON.parse`/受限解析器或沙箱（vm、isolated-vm）；采集 URL 参数做规范化与白名单，禁止路径穿越；内容发布侧对 JS 关键字做过滤只能作为补充手段；Node 进程降权并限制出网。
- **响应**：发现可疑文章内容与采集请求后，删除文章、检查采集服务日志中的穿越参数，并排查 Node 进程是否已产生反弹连接或子进程。
