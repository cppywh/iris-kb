---
id: web-php-file-inclusion-php-filter-base64-source-read
title: php://filter/convert.base64-encode 任意文件读取：include/file_get_contents 参数可控时的基础读源码原语
type: scenario
domain: web
path: web/php/file-inclusion
technique: php-filter-base64-resource-read
aliases:
- php://filter 读源码
- convert.base64-encode
- resource=flag
- PHP 伪协议任意文件读取
- php filter wrapper file read
tags:
- php
- lfi
- php-filter
- file-read
- base64
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V759
  verified_at: '2026-11-14T13:57:15+08:00'
  notes: 已对照原文与图01-03核对：?p=php://filter/convert.base64-encode/resource=flag 的响应base64解码即得源码注释中的 //n1book{afr_1_solved}，dump die('no no no') 与原文一致；已修正PoC中base64样例的手写截断错字（原样例解码为 //n1book?）。未本地复跑（CTF靶场单点）。
---

## 一句话结论

当 PHP 应用把用户参数直接交给 `include`/`require`/`file_get_contents` 等文件函数时，传 `php://filter/convert.base64-encode/resource=<path>` 可让 PHP 先以 base64 编码读取目标文件再返回，绕过“包含 PHP 文件会被执行/源码不输出”的问题，解码响应即得到任意文件（源码、flag、配置）内容。

## 原理

- **php://filter 是流包装器**：`php://filter` 在执行资源读取前对数据流套用一层或多层过滤器。语法为 `php://filter/[read=<filter>]/resource=<目标>`；`read=` 表示对读取方向应用过滤器，可省略 `read=`。
- **convert.base64-encode 的作用**：把目标文件内容整体 base64 编码后输出。`include`/`require` 会把目标当 PHP 执行，直接包含 `flag.php` 往往只输出执行结果而不是源码；先 base64 编码后，文件内容变成纯文本 base64，不会被 PHP 解析，响应中即可完整拿到源码/flag。
- **为什么是任意文件读取**：`resource=` 可指向本地任意路径（相对/绝对均可），过滤器只改变编码不改变可达范围；配合 `../` 可读 Web 根之外的 `/etc/passwd` 等敏感文件。
- **依赖与边界**：`php://filter` 是本地包装器，读取本地文件不依赖 `allow_url_fopen`/`allow_url_include`；但目标文件需 PHP 进程可读。若应用对参数做了 `php://`、`filter`、`resource`、`base64` 等关键字黑名单，则需要插入额外过滤器、部分 URL 编码等绕过（见既有卡）。
- **典型场景**：文件包含点、模板/页面加载参数、`file_get_contents($_GET['file'])` 形式的预览/下载接口。

## 触发条件

- 用户输入被拼进 `include`/`require`/`file_get_contents`/`readfile` 等文件函数，未做白名单或路径规范化。
- 参数未被过滤 `php://`、`filter`、`resource` 等关键字（或存在绕过空间）。
- 目标文件对 Web 进程可读；响应会把读取内容返回给攻击者（回显型），或无回显时需另找外带方式。

## 利用步骤

1. 找到可控文件参数（如 `?p=hello` 对应页面/文件加载）。
2. 直接把参数换为 `php://filter/convert.base64-encode/resource=flag`，读取响应中的 base64 串。
3. 本地 base64 解码，得到文件内容（源码/flag）。
4. 读源码时把 `resource=` 换成目标源码路径（如 `resource=index.php`、`resource=../config.php`），再解码审计；读系统文件用 `resource=/etc/passwd`。

## PoC

原文 afr_1（`?p=` 参数被拼进文件读取/包含）：

```text
GET /?p=php://filter/convert.base64-encode/resource=flag HTTP/1.1
Host: 192.168.10.22

→ PD9waHAKZGllKCdubyBubyBubycpOyAvL24xYm9va3thZnJfMV9zb2x2ZWR9
```

```bash
# 解码
echo 'PD9waHAKZGllKCdubyBubyBubycpOyAvL24xYm9va3thZnJfMV9zb2x2ZWR9' | base64 -d
→ <?php
die('no no no');
//n1book{afr_1_solved}
```

原文 flag 藏在源码注释中：`//n1book{afr_1_solved}`。

## 变体与关联

- **关键字黑名单绕过**：在 `filter` 与 `resource` 间插入过滤器打断 `ter/res` 子串，见 [[web-php-file-inclusion-php-filter-insert-bypass]]；`resource=` 检查与实际包含不一致，见 [[web-php-file-inclusion-php-filter-resource-check-bypass]]。
- **编码链变体**：`convert.iconv`/`convert.base64-encode` 组合隐藏关键字，见 [[web-php-file-inclusion-filter-chain-cp037-double-urlencode]]。
- **file:// 替代**：`../` 被过滤或需要绝对路径时用 `file://` 包装器，见 [[web-php-file-inclusion-file-wrapper-local-read]]。
- **filter chain 进阶**：`convert.iconv` 生成任意字节实现无文件包含 RCE，见 [[web-php-file-inclusion-filter-chain-fileless-rce]]。
- **后续链**：读到源码/配置中的数据库口令、SECRET_KEY、云凭据后进一步提权（如 Flask session 伪造，见 [[web-python-ssti-flask-file-read-secret-key-session-forge]]）。

## 检测与防御

- 文件包含/读取使用白名单（固定页面 ID 到路径的映射），不接受用户直接传路径；必须拼接时用 `basename()` + `realpath()` 校验前缀。
- 禁用/过滤 `php://`、`file://`、`data://` 等包装器：`allow_url_include=Off`，并对输入做 `str_contains` 黑名单校验（注意绕过变体）。
- Web 进程用低权限运行，敏感文件（flag、配置、密钥）不放在 Web 可读路径或设置更严格权限。
- 监控请求中出现 `php://filter`、`convert.base64-encode`、`resource=` 的访问（WAF/日志规则）；对包含类接口做异常读取告警。
