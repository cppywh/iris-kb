---
id: web-php-file-inclusion-xinhu-oa-view-mpathname-m-a-surl-base64-include
title: 信呼OA View.php 的 include_once 被 m/a/surl 三步控制：indexClassAction.getshtml 把 base64 还原的 surl 拼成 .php 路径后包含任意 PHP 文件
type: scenario
domain: web
path: web/php/file-inclusion
technique: xinhu-oa-view-mpathname-displayfile-surl-base64-include
aliases:
- 信呼OA 任意文件包含
- Xinhu OA LFI
- View.php include_once mpathname
- getshtmlAction surl 文件包含
- base64decode 过滤失效
- jmuncode 参数过滤
tags:
- php
- xinhu-oa
- file-inclusion
- lfi
- base64
- filter-bypass
- code-audit
- dynamic-dispatch
cve: []
severity: high
confidence: high
status: draft
created: '2026-11-16'
updated: '2026-11-16'
affected_versions: 信呼OA v2.3.1（原文测试版本）
---

## 一句话结论

信呼OA 的 `include/View.php` 在 `include_once($mpathname)` 之前会用 `$xhrock->displayfile` 覆盖包含路径：`$xhrock` 的类名由 GET `m` 决定（`m=index` → `indexClassAction`，加载 `webmain/index/indexAction.php`），再通过 GET `a` 调用任意 Action 方法（`a=getshtml` → `getshtmlAction()`）；该方法把 GET `surl` 经「base64decode」还原后拼成 `P.surl.php` 赋给 `displayfile`，而 `base64decode` 里对 `! . :` 的敏感字符替换对 base64 编码值完全无效，最终实现按相对路径包含任意已存在的 `.php` 文件（配合可写入的 PHP 文件即可 getshell）。

## 原理

- **包含点**（include/View.php 第 71-72、88 行）：
  ```php
  $mpathname = $tplpaths.$tplname;
  if($xhrock->displayfile!='' && file_exists($xhrock->displayfile)) $mpathname = $xhrock->displayfile;
  // ...
  include_once($mpathname);
  ```
  默认模板路径写死不可控，但 `$xhrock->displayfile` 非空且文件存在时会覆盖包含目标。
- **对象与方法可控**：
  - `$clsname = $m.'ClassAction';`，`$xhrock = new $clsname();`，而 `$m = $rock->get('m', $m)`；
  - `$actfile = $rock->strformat('?0/?1Action.php', $actpath, $m)` 按 `m` 定位 `webmain/<模块>/<m>Action.php`；`m=index` 即加载 `webmain/index/indexAction.php`；
  - `$actname = $a.'Action';`，`$a = $rock->get('a', $a)`，随后 `$actbstr = $xhrock->$actname();` 动态调用该方法。`m`、`a` 都取自 `$_GET`，只经过 `rockClass::get()` → `jmuncode()` 的关键字/XSS 过滤（不改变普通值），均可控。
- **surl 可控 + 过滤失效**（webmain/index/indexAction.php `getshtmlAction()`）：
  ```php
  $surl = $this->jm->base64decode($this->get('surl'));
  if(isempt($surl))exit('not found');
  $file = ''.P.''.$surl.'.php';
  if(!file_exists($file))$file = ''.P.''.$surl.'.shtml';
  if(!file_exists($file))exit('404 not found '.$surl.'');
  $this->displayfile = $file;
  ```
  `base64decode()`（include/chajian/jmChajian.php）先 `str_replace(['!','.', ':'], ['+','/','='], $str)` 再 `base64_decode`。base64 合法输出字符集本来就不含 `!`、`.`、`:`，所以对正常 base64 输入该替换是空操作，攻击者把 `../../phpinfo` 编码成 `Li4vLi4vcGhwaW5mbw==` 后可原样还原，过滤形同虚设。
- **为什么能包含**：`$file = P . $surl . '.php'` 后缀固定为 `.php`，`file_exists` 校验只要求目标文件真实存在；`$surl` 中的 `../` 未过滤，包含路径由 PHP 按相对路径解析，`surl=../../phpinfo` 即包含站点外的 `phpinfo.php`（原文目录关系 view.php/../../phpinfo.php）。之后 `View.php` 检测到 `displayfile` 非空且文件存在，覆盖 `$mpathname` 并 `include_once`，PHP 文件被当作代码执行。
- **边界**：`file_exists` 检查使 `php://filter` 等伪协议不可用（伪协议路径不存在），只能指向磁盘上已存在的 `.php`/`.shtml` 文件。

## 触发条件

- 目标运行信呼OA（原文 v2.3.1 源码）；攻击者能登录协同办公系统取得会话（原文要求先登录后台）。
- 可访问 index 模块路由：`/?m=index&a=getshtml&surl=<base64>`。
- 欲包含的 `.php` 文件在服务器上存在（`file_exists` 通过）；PHP 未启用会阻止相对路径的 open_basedir 限制（或目标在限制范围内）。

## 利用步骤

1. 登录信呼OA，取得有效会话 Cookie。
2. 选定目标相对路径（相对入口脚本 CWD），如 `../../phpinfo`，做 base64 编码：`Li4vLi4vcGhwaW5mbw==`。
3. 请求 `/?m=index&a=getshtml&surl=Li4vLi4vcGhwaW5mbw==`：View.php 先实例化 `indexClassAction`，调用 `getshtmlAction()`，`displayfile` 被设为 `<P>/../../phpinfo.php`。
4. 回到 View.php 的 `include_once($mpathname)`，目标 PHP 被执行/回显（原文成功包含已知相对路径下的 phpinfo.php）。
5. 需要 getshell 时，先通过上传/日志等可控写文件手段落一个 `.php`，再用本包含点执行；也可借 `a` 参数调用同 Action 的其他方法扩大操作面。

## PoC

```http
GET /xinhu-master/?m=index&a=getshtml&surl=Li4vLi4vcGhwaW5mbw== HTTP/1.1
Host: <target>
Cookie: <登录后的有效会话>
```

`Li4vLi4vcGhwaW5mbw==` 为 `../../phpinfo` 的 base64；原文实测页面回显 phpinfo（PHP 7.3.4）。

## 变体与关联

- 动态调用 `$xhrock->$actname()` 意味着 GET `a` 可触达 `indexClassAction` 的任意方法，不限于 getshtml，可结合其他方法寻找新 sink。
- 同 CMS 的其他入口：base64 过滤绕过型 SQL 注入 [[web-generic-sqli-xinhu-base64-filter-bypass-admin-actions]]、登录绕过 [[web-generic-auth-xinhu-logincheck-empty-inheritance-bypass]]、上传型 [[web-generic-file-upload-xinhu-oa-qcloudcos-runt-fileid-upload-exec]]，可与本包含点组合成完整 RCE。
- 通用 PHP 包含技巧（伪协议、日志包含、filter chain）见同目录其他卡片；本卡因固定 `.php` 后缀与 `file_exists` 校验，伪协议路线不可用，属「受限包含 + 路径穿越」。

## 检测与防御

- 不要用用户可控的类名/方法名做动态实例化与调用；`m`、`a` 应走白名单映射。
- 包含路径应 `realpath` 后校验前缀必须位于模板目录内，禁止 `..`、绝对路径与外部可写文件；`displayfile` 机制可整体移除，模板路径只允许固定集合。
- 检测：请求同时出现 `m=index&a=getshtml` 且 `surl` 为 base64（尤其含 `Li4v` 即 `../` 的特征）；`include_once` 打开非预期路径；日志中 `404 not found` 后紧跟可疑 surl 探测。
- 加固：开启 `open_basedir` 限制包含范围；Web 进程最小权限；后台会话强制登录与访问控制（原文入口需登录）。
