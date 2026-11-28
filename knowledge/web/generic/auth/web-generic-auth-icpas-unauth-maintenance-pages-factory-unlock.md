---
id: web-generic-auth-icpas-unauth-maintenance-pages-factory-unlock
title: ICPAS 未授权维护页面：/html/system.html 泄露终端与 ESL 密码，/html/factory.html 用硬编码解锁密码 Rdc070# 进厂家维护
type: scenario
domain: web
path: web/generic/auth
technique: icpas-unauth-maintenance-pages-factory-unlock
aliases:
- ICPAS 未授权访问
- /html/system.html
- /html/factory.html
- /prison/index.html
- 厂家维护解锁密码 Rdc070#
- ESL 密码 ClueCon
- 终端密码 1234
tags:
- icpas
- iot
- auth-bypass
- unauthorized-access
- info-disclosure
- factory-page
- device
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V852
  verified_at: '2026-11-16T08:26:33+08:00'
  notes: 已对照原文与23图核对：/prison/#/Analyze智慧监狱模块（图21）、/html/system.html高级参数页泄露终端密码1234/ESL密码ClueCon（图22）、/html/factory.html厂家维护页及解锁密码Rdc070#（图23）均属实；设备经同端点归为ICPAS与库内既有卡一致。跳过的上传/读取/命令执行/后门账号均已有verified卡覆盖且端点一致。原文未演示保存配置或用泄露口令登录其他服务，confidence=medium合理；无版本信息未set-versions
---

## 一句话结论

ICPAS（IP 网络对讲广播系统）把内部维护页面作为静态 HTML 直接放在 Web 根下且不做鉴权：`/html/system.html` 打开即为高级参数页（泄露终端密码 `1234`、ESL 密码 `ClueCon` 等），`/html/factory.html` 是厂家维护页、解锁密码硬编码为 `Rdc070#`，`/prison/index.html` 则直接进入智慧监狱业务模块；攻击者无需登录即可读取设备配置与凭据，并解锁厂家级参数页面。

## 原理

- 设备 Web 前端把登录后使用的管理页面（系统参数、厂家维护、业务模块）以独立 HTML 的形式放在 Web 根目录（`/html/`、`/prison/`），访问控制只做在登录页与首页菜单/后端部分接口上，没有对这些静态页面与深层路由做统一鉴权或重定向。
- `/html/system.html` 是“高级参数”页：页面直接展示终端密码（`1234`）、ESL 密码（`ClueCon`）、定时开关机、串口短信、报警处理方式、广播传输参数、媒体格式等设备配置，未登录访问即回显。
- `/html/factory.html` 是厂家维护页，页面本身可访问，但关键配置项被“解锁密码”保护；该密码在前端/源码中硬编码为 `Rdc070#`，输入后即可解锁设备登录类型、会议最大参与方/会议组数、IFLY 语音合成、特殊定制版本等厂家级配置。
- `/prison/index.html` 是“智慧监狱”业务模块的前端入口（点调情况分析、监外人员分析等图表），同样不需要登录即可打开。
- 为什么成立：这类设备的“权限”往往只被实现为前端页面跳转（登录后显示菜单），后端静态资源与部分接口默认放行；页面里展示的终端密码、ESL 密码等敏感值因此对外泄露。ESL 密码 `ClueCon` 是 FreeSWITCH event socket 的默认密码，说明设备媒体服务可能使用默认凭据（原文仅展示该配置项，未验证 ESL 实际连接）。
- 原文对该部分的验证限于页面可未授权打开与配置值回显，未演示修改/保存配置或使用泄露密码登录其他服务，故本卡 confidence 标 medium。

## 触发条件

- 目标为 ICPAS/IP 网络对讲广播系统，Web 服务可达。
- Web 根下存在 `/html/system.html`、`/html/factory.html`、`/prison/index.html` 等页面，且反向代理/设备本身未限制这些路径。
- 厂家维护页解锁密码未被修改（硬编码 `Rdc070#`）；终端/ESL 密码沿用页面中展示的值。

## 利用步骤

1. **未授权参数页**：直接访问 `http://target/html/system.html`，记录终端密码、ESL 密码与设备参数（广播传输、报警、串口等）。
2. **厂家维护页**：访问 `http://target/html/factory.html`，在“解锁密码”处输入 `Rdc070#`，解锁设备登录类型、会议规模、语音合成、定制版本等厂家配置项。
3. **业务模块**：访问 `http://target/prison/index.html`，确认智慧监狱等模块页面未授权可达。
4. **凭据复用**：用页面泄露的终端密码/ESL 密码尝试登录终端管理或相关媒体服务；结合同设备其他未授权接口（上传、文件读写、ping 命令注入等）进一步控制设备。
5. 若页面仅可读不可写，仍可用于信息收集（型号、参数、密码），为后续利用同设备接口提供输入。

## PoC

```http
GET /html/system.html HTTP/1.1
Host: target

GET /html/factory.html HTTP/1.1
Host: target
# 页面“解锁密码”输入：Rdc070#

GET /prison/index.html HTTP/1.1
Host: target
```

页面回显中可见（原文截图）：高级参数页的 `终端密码: 1234`、`ESL密码: ClueCon`，厂家维护页的解锁输入框与设备登录类型/会议参数等选项。

## 变体与关联

- [[web-generic-auth-icpas-license-aes-hardcoded-key-800823]]：同设备的许可证伪造与默认/后门账号（`administrator/800823`），可与本卡的未授权页面组合使用。
- 同设备其它接口卡：[[web-generic-file-upload-icpas-addscenedata-php-webshell]]、[[web-generic-file-upload-icpas-uploadjson-path-traversal-arbitrary-write]]、[[web-generic-file-inclusion-icpas-getjson-path-traversal-read]]、[[web-generic-file-inclusion-icpas-exportrecord-downname-file-download]]、[[web-generic-ssrf-icpas-rj-get-token-file-scheme]]、[[web-php-rce-icpas-ping-ip-exec-command-injection]]。
- 变体：同类设备常把 `/html/`、`/config/`、`/system/` 等内部页面直接暴露；厂家解锁密码可能在 JS、源码或固件字符串中找到；也可用目录扫描发现未在菜单中出现的页面。
- 边界：若部署层（网关/反代）对 `/html/factory.html` 等路径加了认证或路径被改，本卡不成立；页面可读不代表能保存配置。

## 检测与防御

- 检测：未登录请求 `/html/system.html`、`/html/factory.html`、`/prison/index.html` 返回 200 且包含设备参数；页面源码/JS 中出现 `Rdc070#`、`ClueCon`、`1234` 等硬编码密码；设备日志中大量直接访问深层页面。
- 修复：对全部管理页面与接口统一做服务端鉴权（不能只靠前端菜单控制）；生产环境移除厂家维护页或要求独立强口令/签名；终端与 ESL 密码改为强随机并强制修改默认值；限制 `/html/`、`/prison/` 等路径的来源 IP。
- 加固：设备默认口令清单检查（`admin/admin`、`administrator/800823`、ESL `ClueCon`）；固件更新到修复未授权访问的版本；Web 前加反向代理统一认证。
