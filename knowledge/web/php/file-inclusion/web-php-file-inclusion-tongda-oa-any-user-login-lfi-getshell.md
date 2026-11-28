---
id: web-php-file-inclusion-tongda-oa-any-user-login-lfi-getshell
title: 通达OA 11.3 任意用户登录获取会话 + 本地文件包含组合 GetShell（综合工具一键利用）
type: scenario
domain: web
path: web/php/file-inclusion
technique: tongda-oa-any-user-login-session-lfi-getshell
aliases:
- 通达OA 任意用户登录
- 通达OA 文件包含 getshell
- tongda-user-session-disclosure
- 通达OA 任意用户登录 + 文件包含
- 通达OA综合利用工具
tags:
- php
- oa
- tongda
- auth-bypass
- session
- file-inclusion
- lfi
- getshell
- tooling
cve: []
severity: critical
confidence: medium
status: verified
affected_versions: 通达OA 11.3（原文工具识别并利用成功的版本）
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V740
  verified_at: '2026-11-14T08:04:31+08:00'
  notes: 已对照原文与 29 张截图核对：图03 kscan 指纹『通达OA网络智能办公系统』、图04 综合利用工具 v210317 日志（版本 11.3、任意用户登录获取 Cookie、pool利用成功、文件包含利用成功、SHELL http://192.168.135.152/NPHALJV.php 密码 x）、图05 蚁剑连接成功、图06 whoami=nt authority\system 与双网卡，卡内工具操作序列与日志逐项一致；图09 fscan 同时报 tongda-user-session-disclosure 与 poc-yaml-tongda-oa-v11.9-api.ali.php-fileupload，卡内已注明后者为同主机另一漏洞未使用。证据边界如实：原文未公开任意用户登录与文件包含的具体接口/参数/载荷，卡内标注『工具化组合链』、confidence=medium 并在原理中注明推断边界。affected_versions『通达OA 11.3（原文工具识别并利用成功的版本）』按图04工具日志保留（产品级利用版本而非公告区间，已在值内注明）。dedup：与既有通达OA appbuilder getdata、Yii2 cookie 反序列化、api.ali 上传 work.php 卡入口/sink 均不同，与通用 LFI 卡为产品级组合场景，非同链。三项跳过成立：Redis CONFIG SET dir/dbfilename 写 shell 与 pentest-initial-access-redis-config-dir-dbfilename-shared-volume-webshell 同链；MS17-010 eternalblue+hashboard 与 pentest-lateral-movement-ms17-010-eternalblue-psexec 同链；Zerologon 置空+secretsdump 与 pentest-ad-zerologon-cve-2020-1472-machine-account-reset-dcsdump-restore 同链（仅横向工具 smbexec 细节差异）；三份 draft 均在 ingest/rejected/drafts。dup-scan.json 无涉及本篇 pair。未执行
    PoC。
---

## 一句话结论

通达OA 11.3 同时存在「任意用户登录」与「本地文件包含」两个漏洞：攻击者先用任意用户登录接口拿到有效管理员 PHPSESSID（无需口令），再借登录后的文件包含入口执行可控文件中的 PHP 代码，最终在 Web 根落地 WebShell；原文用「通达OA综合利用工具 v210317」把两步串成一次「获取 Cookie → 文件包含 GetShell」的一键利用，蚁剑连接后获得目标机 SYSTEM 权限。

## 原理

- **任意用户登录（会话泄露）**：通达OA 的部分会话签发接口未严格校验用户身份，可被未认证请求诱导返回/接受任意用户（含管理员）的有效 `PHPSESSID`。OA 的访问控制完全依赖该 Cookie 判定登录态，因此拿到管理员会话即等价于绕过登录。原文工具的日志明确显示「正在尝试利用任意用户登录漏洞获取Cookie …… pool利用成功 / 已自动填充」，fscan 对该主机的指纹也命中 `tongda-user-session-disclosure`，可佐证其性质是会话泄露而非口令爆破。
- **本地文件包含**：通达OA 登录后存在把用户可控路径拼进 `include`/`require` 的功能点。攻击者先把 PHP 代码写入应用可读的文件（上传目录、session 文件、日志、缓存等），再让包含入口去包含该文件；PHP 解析到 `<?php` 即执行，`include` 之前的二进制/文本内容只作为输出，不影响代码执行。
- **两洞组合为什么成立**：文件包含入口位于登录后的功能面，任意用户登录消除了唯一的鉴权门槛；剩下只需一个「内容可控且路径可预测」的文件作为包含目标。原文工具把会话获取、文件写入与包含触发自动化，最终返回形如 `http://<target>/<随机名>.php` 的 WebShell 地址与连接密码。
- **权限来源**：WebShell 的权限取决于 OA 服务进程账号。案例中通达OA 在 Win7 上以高权限运行，`whoami` 返回 `nt authority\system`，因此直接获得系统权限。
- **证据边界**：原文只展示了综合工具的界面与运行日志，未公开任意用户登录的具体接口、文件包含的参数名与写入载荷，因此本卡按「工具化组合链」记录，具体端点细节未在原文体现，置信度标 medium。

## 触发条件

- 目标为通达OA 11.3（原文工具识别并成功利用的版本）。
- 任意用户登录接口可未授权访问，能换取有效管理员会话 Cookie。
- 登录后存在可访问的本地文件包含入口，且应用可读到攻击者可控内容的文件（上传文件/会话文件/日志等）。
- 或者攻击者直接使用支持该组合链的集成工具，工具版本需覆盖对应漏洞（原文为 v210317）。

## 利用步骤

1. 指纹识别：对 80 端口扫描，页面标题/指纹命中「通达OA网络智能办公系统」；fscan 可报 `tongda-user-session-disclosure`、`poc-yaml-tongda-oa-v11.9-api.ali.php-fileupload` 等指纹（后者为同主机上的另一漏洞，本例未使用）。
2. 打开集成工具，填入目标地址（如 `http://<target>`），点击「获取Cookie」：工具先识别版本（日志：当前通达OA版本为 11.3），再走任意用户登录漏洞取得管理员 PHPSESSID 并自动填充。
3. 工具中选择「文件包含GetShell」，点击「一键利用」；日志依次出现「正在尝试利用本地文件包含漏洞… / 利用成功 / SHELL如下: http://<target>/<随机名>.php / 密码: <pass>」。
4. 用蚁剑（AntSword）等客户端添加 PHP 类型记录：URL 填工具返回的 WebShell 地址，连接密码填工具返回值，即可执行命令。
5. 若目标是内网主机，蚁剑可配置 SOCKS5 代理（指向 MSF `socks_proxy` 等中转）后连接 WebShell，参考 [[pentest-lateral-movement-cs-beacon-foreign-listener-msf-autoroute-socks-pivot]]。

## PoC

原文无手工 PoC，以下为工具操作序列（界面流程）与关键日志；工具不提供下载地址：

```text
[目标地址] http://<target>
[获取Cookie] 点击
  日志: 当前通达OA版本为: 11.3
  日志: 正在尝试利用任意用户登录漏洞获取Cookie...
  日志: pool利用成功 / 已自动填充
[利用方式] 文件包含GetShell
[一键利用] 点击
  日志: 正在尝试利用本地文件包含漏洞...
  日志: 利用成功
  日志: SHELL如下: http://<target>/<随机名>.php
  日志: 密码: <pass>
```

```text
# 蚁剑记录
URL:  http://<target>/<随机名>.php
连接密码: <pass>
连接类型: PHP / 编码 UTF8
```

## 变体与关联

- 同产品其他利用链（不同版本/入口/sink，互不重复）：[[web-php-rce-tongda-oa-api-ali-upload-work-php-json-eval-iconv]]（v11.8 前台文件上传 + work.php 通配符穿越 + eval）、[[web-php-rce-tongda-oa-appbuilder-getdata-portal-eval]]、[[web-php-deserialization-tongda-oa-yii2-csrf-cookie-batchqueryresult-rce]]。
- 手工化变体：若工具不可用，可按 fscan 的 `tongda-user-session-disclosure` 指纹定位任意用户登录接口，再结合会话文件/日志文件包含的标准 LFI 技巧（session 文件包含、日志投毒）复现；通用手法见 [[web-php-file-inclusion-access-log-poisoning-webshell]]、[[web-php-file-inclusion-php-error-log-poisoning-webshell]]。
- 后利用：拿到 SYSTEM 后可继续 MS17-010、哈希抓取与内网横向；本例随后即用 EternalBlue 作为备选路径并做域内渗透。

## 检测与防御

- 检测：未登录请求即返回/刷新 `PHPSESSID` 且随后以管理员身份访问后台；同一来源短时间内批量请求登录/会话接口；文件包含参数出现 `../`、`php://filter`、`/tmp/sess_`、日志文件路径等特征；Web 根出现随机命名、内容含 `<?php eval`/`<?php @eval` 的 PHP 文件。
- 修复：升级通达OA 至修复任意用户登录与文件包含的版本；对会话签发接口强制身份校验并绑定来源；文件包含使用白名单路径映射，禁止用户输入直接进入 `include`。
- 加固：OA 以低权限服务账号运行，Web 目录与上传目录分离且上传目录不解析 PHP；部署 WAF 拦截文件包含与异常会话请求；对 Web 根做文件完整性监控。
