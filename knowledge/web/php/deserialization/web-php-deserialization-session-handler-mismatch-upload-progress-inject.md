---
id: web-php-deserialization-session-handler-mismatch-upload-progress-inject
title: session 处理器不一致且无可控会话值：用 upload_progress 把 |序列化对象 写进文件名，php 处理器按 | 切分后反序列化
type: scenario
domain: web
path: web/php/deserialization
technique: php-session-handler-mismatch-upload-progress-filename-injection
aliases:
- Jarvis OJ PHPINFO
- session.serialize_handler 不一致
- php_serialize 写 php 读
- upload_progress 文件名注入
- PHP_SESSION_UPLOAD_PROGRESS 利用
tags:
- php
- deserialization
- session
- serialize-handler
- upload-progress
- file-upload
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:14:26+08:00'
  notes: 已对照原文核对：种处理器格式、php 处理器按 | 切分后反序列化、session.upload_progress 在脚本执行前写 session 文件、题目 php.ini 为 php_serialize 而 index.php ini_set 为 php、文件名带 |O:... 触发 OowoO eval 链均与原文一致；注意原文明确写本地搭建复现未成功，最终成功证据引用外部文章截图（本地未收录），且与 session-upload-progress-lfi 卡区别在于不依赖 LFI 而是处理器不一致反序列化；CTF 题原文未标记受影响版本；PoC 未独立执行
---

## 一句话结论

当会话写入端与读取端使用不同的 `session.serialize_handler`（例如写入走 `php_serialize` 的整数组序列化、读取脚本却切到 `php` 的 `键|序列化值` 格式）且应用没有提供可控的 `$_SESSION` 赋值点时，可以借助 `session.upload_progress` 机制把 `|<序列化对象>` 放进上传文件名，PHP 在脚本执行前把进度数据（含文件名）写进 session 文件；随后 `php` 处理器把文件中第一个 `|` 之后的内容直接 `unserialize()`，实例化攻击者指定的对象并触发其魔术方法执行代码。

## 原理

- 三种会话处理器格式：`php` 为 `键名|serialize(值)`；`php_binary` 为 `键名长度对应字符 + 键名 + serialize(值)`；`php_serialize` 为整个 `$_SESSION` 数组的 `serialize()` 结果。格式不同，写读两端不一致时数据会被按错误格式解析。
- `php` 处理器解析 session 文件时，会以 `|` 为分隔符：前段当作键名，`|` 之后的内容直接做 `unserialize()`。若整个文件里第一个 `|` 出现在攻击者可控的字符串中，攻击者就能控制“`|` 之后”的完整字节，使其成为任意序列化对象。
- 关键前提是“写入端不是 `php` 格式”。`session.upload_progress` 机制在文件上传请求处理阶段、用户脚本执行之前，就把 `PHP_SESSION_UPLOAD_PROGRESS` 对应的进度数组（包含 `filename`）写入 session 文件，写入时使用当时生效的 `session.serialize_handler`（题目环境 php.ini 中为 `php_serialize`，代码里却 `ini_set('session.serialize_handler','php')`，形成错位）。
- 进度数据被整体序列化后形如 `a:1:{s:24:"upload_progress_<值>";a:5:{…s:8:"filename";s:<N>:"<文件名>";…}}`。攻击者把文件名设为 `|O:5:"OowoO":1:{…}`，session 文件里第一个 `|` 便落在该字符串内；读取脚本按 `php` 格式解析：`|` 之前整段被当作“键名”（无意义但可接受），`|` 之后的 `O:…` 开始被 `unserialize()`，反序列化在该对象结束时停止，后续字节被忽略。
- 只要目标类中存在魔术方法（`__destruct`/`__wakeup`/`__toString` 等）执行可控代码（如 `eval($this->mdzz)`），对象实例化/销毁时即命令执行；响应中能看到执行结果。
- 文件名中的双引号需要转义为 `\"` 写入 multipart 文件名，保证序列化串中的引号原样落进 session 文件。

## 触发条件

- 应用中存在 `unserialize`-by-session 的结构：写入与读取使用不同的 `session.serialize_handler`（常见于 php.ini 默认 `php_serialize`、脚本内 `ini_set(...,'php')`，或不同脚本/不同配置混用）。
- `session.upload_progress.enabled=On`（PHP 默认开启），且攻击者可发送带 `PHP_SESSION_UPLOAD_PROGRESS` 字段的文件上传请求。
- 应用没有提供可直接控制的 `$_SESSION` 赋值点，无法用常规写法把 `|payload` 写入会话值——这正是需要 upload_progress 的场景。
- 存在可被实例化且魔术方法能执行代码的类（`eval`/`system`/`include` 等），或可被利用的原生类 gadget。
- PHP 5.5.4+（`php_serialize` 可用）；不同 PHP/配置下进度数据的包装格式与可用性需按目标 phpinfo 确认。

## 利用步骤

1. 通过 phpinfo 页面/报错确认 `session.serialize_handler`（默认值）、`session.upload_progress.enabled`、`session.save_path`，以及脚本内是否用 `ini_set` 切换处理器。
2. 确定目标类的序列化结构（类名、属性名、命令字段），构造 `|<serialize($obj)>`；如用 eval 型 gadget，把命令写入对应字段。
3. 本地构造上传表单：`PHP_SESSION_UPLOAD_PROGRESS=123` + 任意文件字段；用 Burp 把上传文件名改成 `|O:…`（引号写成 `\"`），`Content-Type` 改为可接受的类型。
4. 保持同一 `PHPSESSID` 发送上传请求，使进度数据连同伪造文件名写入 session 文件；若 `session.upload_progress.cleanup=On` 会很快清理，需要对同一会话并发/重复发送。
5. 立即请求会读取 session 的页面（如 `index.php`），`session_start()` 按 `php` 处理器解析，`|` 后的对象被反序列化并触发魔术方法。
6. 从响应读取命令执行结果；命令无回显时改为写文件/外带。

## PoC

```html
<form action="http://target/index.php" method="POST" enctype="multipart/form-data">
    <input type="hidden" name="PHP_SESSION_UPLOAD_PROGRESS" value="123" />
    <input type="file" name="file" />
    <input type="submit" />
</form>
```

```php
<?php
// 本地生成 payload（类与字段按目标源码调整）
class OowoO { public $mdzz; }
$o = new OowoO();
$o->mdzz = 'print_r(scandir(dirname(__FILE__)));';
echo serialize($o);
// 得到 O:5:"OowoO":1:{s:4:"mdzz";s:36:"print_r(scandir(dirname(__FILE__)));";}
```

```text
# 抓包后修改 multipart 文件名（引号转义，前缀 |）：
Content-Disposition: form-data; name="file"; filename="|O:5:\"OowoO\":1:{s:4:\"mdzz\";s:36:\"print_r(scandir(dirname(__FILE__)));\";}"
```

说明：结构复现的通用 payload，类/属性/命令按目标源码调整；不访问、不执行。

## 变体与关联

- 变体：写入端为 `php_serialize`、读取端为 `php` 是经典方向；`php_binary` 与 `php` 混用同样可构造错位（注意二进制键名前缀）。
- 变体：若有可直接赋值的 `$_SESSION` 键，可不用 upload_progress，直接把 `|O:…` 写进该键（见关联卡）。
- 变体：`session.upload_progress.cleanup=On` 时用并发上传 + 并发读取竞争；或改用日志/缓存等其它可控文本载体。
- 变体：payload 可换成原生类 gadget（`SoapClient` SSRF、`Error/Exception` XSS 等）而不限于自定义 eval 类。
- 关联：[[web-php-deserialization-session-soapclient-crlf-ssrf]]（同样利用处理器不一致，但已有可控 session 值并接 SoapClient CRLF/SSRF）；[[web-php-deserialization-session-progress-phar-quotedprintable-filter-decode]]（同样用 `PHP_SESSION_UPLOAD_PROGRESS` 落 session 文件，但目的是承载 phar 字节）；[[web-php-deserialization-session-s-hex-escape-admin-forge]]（会话序列化格式构造）。

## 检测与防御

- 检测：会话文件/请求中出现 `upload_progress_` 且 `filename` 含 `|O:`、`|a:` 等序列化片段；同一会话短时间内大量上传请求紧接读取请求；phpinfo 暴露 `session.serialize_handler` 配置。
- 防御：全站统一 `session.serialize_handler`（推荐 `php_serialize` 并确保所有入口一致），禁止脚本内临时切换；`session.upload_progress.enabled=Off`（不用该功能时）。
- 加固：生产环境移除 phpinfo/调试页面；对 session 数据做完整性校验；反序列化使用 `allowed_classes` 白名单；及时升级 PHP 并统一配置管理。
