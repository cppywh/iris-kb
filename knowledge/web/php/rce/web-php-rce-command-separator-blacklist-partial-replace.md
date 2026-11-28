---
id: web-php-rce-command-separator-blacklist-partial-replace
title: PHP 命令注入分隔符黑名单补全绕过：删掉 ; 与 && 后 &/|/|| 仍可拼接，只替换「竖线+空格」时裸 | 直通
type: scenario
domain: web
path: web/php/rce
technique: command-separator-blacklist-partial-replace
aliases:
- 命令注入分隔符黑名单绕过
- shell 控制符枚举绕过
- 管道符加空格过滤绕过
- DVWA 命令注入 High 绕过
- str_replace 黑名单不完整命令注入
tags:
- php
- rce
- command-injection
- blacklist-bypass
- shell
- separator
- dvwa
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V788
  verified_at: '2026-11-14T22:30:39+08:00'
  notes: 已对照原文核对：Low 无过滤（;ls /、&&、&、||、|）、Medium 仅删『&&』与『;』（baidu.com & pwd、baidu.com | pwd、baidu.com || pwd 均成功）、High 替换表为『| 』（竖线+空格）故 127.0.0.1|ls 直通，均与原文逐段一致；Impossible 为防御代码讲解（stripslashes+explode+is_numeric+Anti-CSRF），跳过合理。未验证点：原文图片为 CSDN 外链、未随文下载（img 目录为空），无法核对截图；PoC 未本机复跑；DVWA 教学环境无受影响版本，affected_versions 留空；frontmatter 无 sources/source_url。dedup top1 为自身，近邻（ping 斜杠过滤写马、命令名改写、空格/斜杠替代等）均非同链；dup-scan 无涉及本卡 pair。
---

## 一句话结论

当命令注入防护用 `str_replace`/`preg_replace` 等对输入原文删除少数几个 shell 控制符时，只要黑名单枚举不全就仍可注入：仅删除 `;` 与 `&&` 时 `&`、`|`、`||` 仍能把命令拼接进 `shell_exec`；即使删除项写成「`|` + 空格」这种带空格的精确子串，不带空格写管道（如 `127.0.0.1|ls`）也不匹配替换规则，照常执行。

## 原理

- PHP 的 `shell_exec`/`system`/`exec`/`passthru` 把拼接后的字符串交给 `/bin/sh -c`，shell 会解析 `;`（顺序执行）、`&&`（前一条成功才执行）、`||`（前一条失败才执行）、`&`（后台执行后继续）、`|`（管道，前一条输出作为后一条输入）、换行、`$()`、反引号等控制语法。删除其中若干字符不会破坏其余控制符的语义。
- 黑名单本质是枚举：`str_replace(array('&&',';'), '', $input)` 只删去这两种字面量，`&`、`|`、`||` 不在枚举内就原样进入 shell。原文 Medium 级用 `baidu.com & pwd`、`baidu.com | pwd`、`baidu.com || pwd` 均成功执行 `pwd`，即证明「漏一个分隔符，整条黑名单失效」。
- 精确子串替换的偏差：DVWA High 级把替换表写成 `'| ' => ''`（竖线加空格）而不是 `'|' => ''`，替换只在输入中出现「`|` 紧跟一个空格」时命中；写成 `127.0.0.1|ls` 时 `|` 后面是 `l` 而非空格，替换不生效，管道仍被 shell 解析。同理，若黑名单只删 `'&&'`，`'&'` 单字符不受影响；只删带空格的组合，去掉空格即绕过。
- 结果：注入的命令与正常 `ping` 共用同一 shell 调用，命令输出经 `shell_exec` 回显到页面 `<pre>` 中，构成完整命令执行。

## 触发条件

- 存在命令拼接 sink（如 DVWA ping 页把 `$_REQUEST['ip']` 拼进 `shell_exec('ping -c 4 ' . $target)`），且未使用 `escapeshellarg`/白名单校验。
- 防护为黑名单删除/替换少数控制符（`;`、`&&`，或带空格的 `| ` 等精确子串），未做 shell 级规范化或整串 IP 校验。
- 目标 shell 为 sh/bash（Linux），`;`、`&`、`|`、`||` 语义可用；Windows cmd 下对应 `&`、`|`、`||` 同样成立。
- 命令执行结果有回显或可写文件/外带（无回显时需另配盲注/外带手段）。

## 利用步骤

1. 先确认无过滤时的基本注入：`;ls /`（或 Windows `& dir`）观察回显，验证 params 进入 shell。
2. 遇到黑名单时逐一枚举等价控制符：`;` 被删则试 `&&`、`&`、`|`、`||`、换行；`&&` 被删则试单个 `&`。
3. 观察过滤是否为「精确子串」：High 级删的是 `'| '`，提交 `127.0.0.1|ls`（竖线后不带空格）即可绕过；若删的是 `'|'` 本身，则改用 `||`、`&`、换行等其它控制符。
4. 回显可用时直接读命令输出；无回显时改用 `;sleep 5` 时间盲注、写 webshell 或 DNS/HTTP 外带。

## PoC

```bash
# 无过滤（Low）：分号 / && / & / || / | 均可拼接
ip=;ls /
ip=baidu.com && pwd
ip=baidu.com & pwd
ip=baidu.com || pwd
ip=baidu.com | pwd

# 仅删除 ; 与 &&（Medium）：&、|、|| 不受影响
ip=baidu.com & pwd
ip=baidu.com | pwd
ip=baidu.com || pwd

# 替换表含 '| '（竖线+空格）而非 '|'（High）：竖线后不带空格即绕过
ip=127.0.0.1|ls
```

```text
# 预期：响应 <pre> 中出现 ls / pwd 等命令输出（原文 DVWA 各级截图已验证）
```

## 变体与关联

- 变体：黑名单只删 `'&&'` 时用单个 `&`；只删 `'||'` 时用 `'|'`；`;` 被删时用换行（`%0a`）或 `$()`/反引号。
- 变体：过滤带空格的组合（`| `、`&& `）时，去掉空格或改用 Tab、`${IFS}` 分隔即可，见空格/斜杠绕过卡。
- 关联：[[web-php-rce-command-injection-space-slash-filter-bypass]]（空格/斜杠过滤）、[[web-php-rce-command-name-blacklist-equivalent-rewrites]]（命令名黑名单改写）、[[web-php-rce-ping-blacklist-newline-curl-staged-script-nc-exfil]]（黑名单漏换行）、[[web-php-rce-ping-ip-regex-no-end-anchor-newline-short-command]]（ping 参数校验未锚定）。
- 边界：使用 `escapeshellarg`/`escapeshellcmd`、参数数组调用或严格 IP 白名单校验时失效；若上层 WAF 在解码后再规范化，带空格变体可能被还原拦截。

## 检测与防御

- 防御：不要用控制符黑名单作为防护；改用 `filter_var($ip, FILTER_VALIDATE_IP)` 整串校验（锚定 `^...$`）、语言内置 API 替代系统命令，或 `escapeshellarg` 逐参数转义。
- 防御：必须拼接时把参数放进参数数组（如 `proc_open` 的数组形式），避免经过 shell。
- 检测：请求参数中出现 `;`、`&&`、`&`、`|`、`||`、`%0a`、`$(`、反引号等控制符（注意 URL 解码后再检测）；Web 进程子进程与命令日志中出现 ping 之外的多余命令。
