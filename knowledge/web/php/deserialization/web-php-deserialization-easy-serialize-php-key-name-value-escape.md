---
id: web-php-deserialization-easy-serialize-php-key-name-value-escape
title: easy_serialize_php：filter 删除关键字造成键名逃逸与键值逃逸，改写 img 读取任意文件
type: scenario
domain: web
path: web/php/deserialization
technique: php-serialize-key-name-and-value-escape-session
aliases:
- 安洵杯 2019 easy_serialize_php
- 键名逃逸
- 键值逃逸
- SESSION flagphp 逃逸
- 过滤关键字删短逃逸
tags:
- php
- deserialization
- character-escape
- session
- key-name-escape
- file-read
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:14:22+08:00'
  notes: 已对照原文与图47-55核对：index.php 的 filter 删除 php|flag|php5|php4|fl1g，extract($_POST) 覆盖 $_SESSION，img 不可控且由 sha1(base64_encode(img_path)) 生成，f=show_image 时 unserialize 后 file_get_contents(base64_decode(img))；键名逃逸 payload _SESSION[flagphp] 与键值逃逸 payload 与图52/54 一致（已把正文键名笔误 phpflag 更正为 flagphp）；CTF 题原文未标记受影响版本；PoC 未独立执行
---

## 一句话结论

应用先 `serialize($_SESSION)`、再用 `preg_replace` 删除 `php|flag|php5|php4|fl1g` 等关键字、最后 `unserialize()` 并 `file_get_contents(base64_decode($userinfo['img']))`：被删关键字使序列化串实际变短而声明长度不变，攻击者可利用 `extract($_POST)` 覆盖 `$_SESSION` 键名做“键名逃逸”，或利用可控键值做“键值逃逸”，把 `img` 改写成目标文件路径读取 flag。

## 原理

- 源码流程：`$function = @$_GET['f'];` 定义 `filter()` 用 `preg_replace('/php|flag|php5|php4|fl1g/i','',$str)`；固定 `$_SESSION['user']='guest'`、`$_SESSION['function']=$function`，随后 `extract($_POST)`（变量覆盖，使 `_SESSION[user]`/`_SESSION[function]` 等可被 POST 覆盖）；`$_SESSION['img']` 由 `img_path` 经 `sha1(base64_encode(...))` 生成、不可直接控制；`$serialize_info = filter(serialize($_SESSION))`；当 `f=show_image` 时 `$userinfo = unserialize($serialize_info); echo file_get_contents(base64_decode($userinfo['img']));`。
- 序列化格式 `s:<N>:"<内容>";` 只按声明长度 `N` 读取。`filter()` 把关键字替换为空串（不是等长替换），序列化串实际变短但声明长度没变，解析器仍按旧长度吞掉后续字节，结构错位。
- **键名逃逸**：`_SESSION[flagphp]` 的键名 `flagphp`（7 字节）经 filter 后 `php` 与 `flag` 都被删除，键名内容变空而 `s:7:` 不变。解析器仍读 7 字节，把紧随其后的 `";s:48:` 吞作键名内容；攻击者给这个键配一个“看起来像键值”的值 `;s:1:"1`，让错位后的解析重新对齐，再让伪造的 `s:3:"img";s:20:"<base64 路径>";` 成为真正的键值对。payload 形如 `_SESSION[flagphp]=;s:1:"1";s:3:"img";s:20:"ZDBnM19mMWFnLnBocA==";}`，`}` 结束数组，`img` 被设为 Base64 编码的目标文件名。
- **键值逃逸**：把 `_SESSION[user]` 设为多个 `flag`（每个 4 字节，filter 后全删），声明长度保留而实际为空，解析器读 `user` 的值时会吞掉后续结构前缀 `";s:8:"function";s:65:"`；同时在 `_SESSION[function]` 的可控值里预置 `a";s:8:"function";s:4:"eval";s:3:"img";s:20:"<base64 路径>";}`，使吞并与截断之后 `function`、`img` 被重新解析为攻击者指定的值。`user` 中 `flag` 的个数决定吞掉的字节数，需与后续结构前缀长度配平。
- 两条路径最终都让 `$userinfo['img']` 指向攻击者选择的文件（Base64 编码），`file_get_contents` 读取后回显；`f=phpinfo` 的 `eval(phpinfo())` 与 `f=highlight_file` 只是题目给的辅助功能。

## 触发条件

- 存在 `serialize()` → 删除关键字的过滤（变短）→ `unserialize()` 的数据流，且反序列化结果有可控键名/键值参与文件读取等 sink。
- 应用对 `$_SESSION` 或等价数组使用 `extract()`/变量覆盖，使至少一个键名和/或一个键值可控，且可同时控制两个参数用于配平。
- 过滤规则会把某些关键字完全删除（长度变小），而不是等长替换。
- 目标 PHP 7.x（`preg_match`/`strlen` 对数组的行为、`extract` 覆盖等按原环境；PHP 8 部分行为不同）。
- 攻击者能本地复刻 `serialize($_SESSION)` 结构与 filter 结果，精确计算吞并字节数。

## 利用步骤

1. 审计确认 `filter()` 删除的关键字集合与 `serialize/unserialize` 顺序，确认 `extract()` 可覆盖 `$_SESSION` 的键名与值。
2. 用 `f=highlight_file` 等回显辅助功能查看源码，确认 `img` 的读取与 Base64 解码方式，以及 flag 文件路径（可从 phpinfo 的 `auto_append_file` 等配置泄露）。
3. **键名逃逸**：POST `_SESSION[flagphp]=;s:1:"1";s:3:"img";s:20:"<目标路径 base64>";}`，请求 `?f=show_image`，观察是否读出文件。
4. **键值逃逸**：POST `_SESSION[user]=flag` 重复若干次，`_SESSION[function]` 设为 `a";s:8:"function";s:4:"eval";s:3:"img";s:20:"<目标路径 base64>";}`，按本地序列化结果调整 `flag` 次数，直到 `img` 被解析为目标路径。
5. 解码回显内容得到 flag；若结构不齐，打印本地 `serialize()`/`filter()` 结果逐字节配平。

## PoC

```http
POST /index.php?f=show_image HTTP/1.1
Content-Type: application/x-www-form-urlencoded

_SESSION[flagphp]=;s:1:"1";s:3:"img";s:20:"ZDBnM19mMWFnLnBocA==";}
```

```http
POST /index.php?f=show_image HTTP/1.1
Content-Type: application/x-www-form-urlencoded

_SESSION[user]=flagflagflagflagflagflag&_SESSION[function]=a";s:8:"function";s:4:"eval";s:3:"img";s:20:"ZDBnM19mMWFnLnBocA==";}
```

说明：`ZDBnM19mMWFnLnBocA==` 为示例路径的 Base64；结构复现的通用 payload，关键字与长度按目标源码调整；不访问、不执行。

## 变体与关联

- 变体：delete-style 过滤（`str_replace` 为空串）都可造成变短逃逸，键名、键值、数组内层结构均可作为吞并目标。
- 变体：若无 `extract` 变量覆盖，可用其他可控 session 键（如用户名、上传文件名）做键值逃逸。
- 变体：键名逃逸同样适用于 `filter(serialize($obj))` 后 `unserialize` 的对象场景，把键名换成属性名即可。
- 关联：[[web-php-deserialization-str-replace-length-shortening-escape]]（经典键值变短逃逸）；[[web-php-deserialization-piapiapia-regex-lengthening-array-bypass-file-read]]（同为 filter 关键字替换，但方向为变长且改邻近字段）；[[web-php-deserialization-session-s-hex-escape-admin-forge]]（session 反序列化的另一种构造技巧）。

## 检测与防御

- 检测：session/序列化参数中出现 `flagphp`、`";s:`、`";}` 等结构片段；序列化串声明长度与实际内容不符；`extract($_POST)` 等变量覆盖调用点附近存在 `unserialize`。
- 防御：不要对序列化文本做删除关键字的过滤；先反序列化到受限结构、逐字段校验后再序列化；使用 `unserialize($data, ['allowed_classes' => false])` 或 JSON。
- 加固：禁止 `extract()` 处理用户输入（改用显式取值）；`file_get_contents` 的路径来自白名单；避免 `eval(phpinfo())` 这类调试代码进入生产。
