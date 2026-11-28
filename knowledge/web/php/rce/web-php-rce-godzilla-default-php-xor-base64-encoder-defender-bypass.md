---
id: web-php-rce-godzilla-default-php-xor-base64-encoder-defender-bypass
title: 哥斯拉默认 PHP_XOR_BASE64 加密器生成 WebShell 免杀 Windows Defender：静态扫描零告警 + 动态连接执行命令
type: scenario
domain: web
path: web/php/rce
technique: godzilla-php-xor-base64-default-encoder-defender-static-dynamic-bypass
aliases:
- 哥斯拉免杀
- PHP_XOR_BASE64 免杀
- Godzilla Defender 绕过
- base64.php 免杀
- 哥斯拉默认加密器
tags:
- php
- webshell
- godzilla
- av-evasion
- defender
- xor
- base64
- static-evasion
- dynamic-evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V751
  verified_at: '2026-11-14T12:07:43+08:00'
  notes: 已对照原文与 07-10 截图核对：GenerateShell 选择 PhpDynamicPayload+PHP_XOR_BASE64、生成 base64.php、Defender 自定义扫描零告警（18:54:27 未发现威胁）、Shell Setting 测试连接 Success、whoami 回显 administrator；原文明确 php 一句话直接被杀。环境 phpstudy 8.1.1.3+Apache 2.4.39+PHP 7.3.4 与 Defender 4.18.2210.6-0 为目标环境版本而非 affected_versions，未设置。未复现。
---

## 一句话结论

在 Windows Server 2019 + Defender 平台 4.18.2210.6-0 环境，直接用 Godzilla（哥斯拉）生成 WebShell 时选择 `PhpDynamicPayload` 有效载荷与内置 `PHP_XOR_BASE64` 加密器（口令与密钥仅作连接凭据），生成的 `base64.php` 在 Defender 全盘/自定义扫描中零告警，上传后 Godzilla 测试连接成功并可执行 `whoami` 等命令；而裸 PHP 一句话会被直接查杀。说明该版本 Defender 对内置 XOR+Base64 编码的 Webshell 静态与动态检测均失效。

## 原理

- **静态侧**：`PHP_XOR_BASE64` 是哥斯拉客户端内置加密器，生成的 PHP 文件不含明文 `eval`/`system`/`assert` 与原始命令字符串，请求与响应数据都经 XOR 再 Base64 编码，落地文件特征与常见一句话马差异大，容易绕过基于关键字/正则的静态查杀。
- **动态侧**：连接后的命令、方法名、参数都在加密通道里传输，PHP 端解密后通过动态函数调用执行；若防护只做简单 HTTP 特征或单文件落地扫描，连接与执行阶段不会触发告警。文中 Defender 在 Webshell 已落地、Godzilla 已连接并执行命令后，扫描仍显示 0 威胁。
- **为什么值得单列**：这是工具默认选项，不需要手写混淆或二次开发；与「手写字符串取反/回调包装」类免杀不同，成本几乎为零，取决于目标 Defender 特征与配置。
- **边界**：效果依赖 Defender 平台/特征库版本与配置（文中为较旧平台 4.18.2210.6-0，未提云保护/ASR 状态）；更新特征、启用云查杀或更严格 ASR 后可能被检出；WebShell 能否上传仍取决于目标是否有写入点。

## 触发条件

- 目标有可写入/上传 PHP 文件的入口（文中 web 环境 phpstudy 8.1.1.3 + Apache 2.4.39 + PHP 7.3.4）。
- 目标 Defender 为文中相近版本且未启用更强的云保护/ASR/篡改防护；WebShell 目录未被单独加固。
- 攻击者持有 Godzilla 客户端，生成端与连接端的加密器、口令、密钥一致。

## 利用步骤

1. Godzilla 主界面 `GenerateShell`：填写密码（如 `pass`）与密钥（如 `key`），有效载荷选 `PhpDynamicPayload`，加密器选 `PHP_XOR_BASE64`，生成 `base64.php`。
2. 将生成的 WebShell 上传到目标 Web 目录（如 `C:\phpstudy_pro\WWW\`）。
3. 用 Defender 对该文件/目录做自定义扫描或全盘扫描，确认零告警（对比：裸 PHP 一句话被查杀）。
4. Godzilla `Shell Setting` 填 URL、密码、密钥，选相同加密器，点击「测试连接」返回 Success。
5. 在命令执行模块运行 `whoami`、文件管理等操作，确认 Webshell 可用。
6. 后续可在此基础上做内网探测、提权或上线 C2（文中在同一主机上继续做 Defender 关闭与 Cobalt Strike 上线）。

## PoC

```text
# Godzilla GenerateShell 配置
密码: pass
密钥: key
有效载荷: PhpDynamicPayload
加密器: PHP_XOR_BASE64
→ 生成 base64.php，上传至 Web 目录

# Shell Setting 使用相同 URL/密码/密钥/加密器
# 测试连接返回 Success 后可执行:
whoami   # 文中回显 win-nvlpsmtj5vg\administrator
```

```text
# 对照：裸 PHP 一句话（如 <?php @eval($_POST['x']);?>）会被 Defender 直接查杀；
# PHP_XOR_BASE64 生成的 base64.php 在同一环境扫描 0 威胁。
```

## 变体与关联

- 变体：Godzilla 其他加密器（`PHP_EVAL_XOR_BASE64`、`PHP_XOR_RAW`）与 Java/JSP 载荷同理；也可手写字符串取反、回调包装等增强免杀。
- 关联：[[web-php-rce-webshell-string-not-dynamic-call-av-bypass]]、[[web-php-rce-webshell-callback-wrapper-variable-function-regex-bypass]]（手写 PHP WebShell 免杀）、[[defense-forensics-godzilla-php-webshell-traffic-decode]]（防守方识别 PHP_XOR_BASE64 流量）、[[pentest-c2-trustedinstaller-nsudo-advancedrun-registry-disable-defender-exclusions]]（同一文中后续关闭 Defender 的手法）。

## 检测与防御

- 检测：Web 目录文件完整性/新增文件监控与前端上传过滤；对疑似 Godzilla 流量做 XOR/Base64 特征识别（见关联取证卡）；Defender 更新特征并启用云保护、ASR 规则与对 Web 目录的实时扫描；监控 `base64.php` 类随机命名文件与异常 POST。
- 防御：Web 进程最小权限、目录不可写、上传白名单；定期扫描 Web 目录；升级 Defender 平台；关闭不必要的 `eval`/动态函数执行面（disable_functions、open_basedir）。
- 说明：原文含 Defender 扫描零告警、Godzilla 连接 Success、whoami 执行的截图；severity medium、confidence high（环境明确，换版本/配置效果可能不同）。
