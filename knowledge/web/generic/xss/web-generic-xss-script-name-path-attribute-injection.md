---
id: web-generic-xss-script-name-path-attribute-injection
title: SCRIPT_NAME 变量注入反射 XSS：URL 路径中的引号经 ThinkPHP __APP__ 原样输出，逃出 href 属性触发 onmouseover
type: scenario
domain: web
path: web/generic/xss
technique: script-name-reflected-xss
aliases:
- SCRIPT_NAME 注入
- ThinkPHP __APP__ XSS
- 路径反射 XSS
- url 属性逃逸 XSS
tags:
- php
- thinkphp
- xss
- reflected
- script-name
- attribute-injection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V846
  verified_at: '2026-11-16T04:52:46+08:00'
  notes: 已对照原文与图17-22核对：SCRIPT_NAME 含 PATH_INFO payload、_PHP_FILE_=rtrim(SCRIPT_NAME,'/')、PHP_FILE→__APP__=strip_tags(PHP_FILE)、U() 拼 __APP__ 输出致 href 属性逃逸、onmouseover 弹窗均与原文及调试器变量一致；medium 保留（依赖 SAPI/服务器配置）。dedup 候选均为其他反射/存储 XSS，非同链
---

## 一句话结论

部分服务器配置下 `$_SERVER['SCRIPT_NAME']` 会包含 PATH_INFO，ThinkPHP 3.2 用 `rtrim($_SERVER['SCRIPT_NAME'],'/')` 定义 `_PHP_FILE_`、再 `define('__APP__', strip_tags(PHP_FILE))`；模板把 `__APP__` 拼进 `href="..."` 等属性且不做 HTML 转义时，URL 路径里注入的 `" onmouseover=alert(/xss/) /` 会闭合属性形成反射型 XSS。

## 原理

- **Source**：请求 `index.php/article/group/id/2/" onmouseover=alert(/xss/) /` 在 PHP 以 CGI/FastCGI + PATH_INFO 方式运行（原文 Windows Apache 2.2.0）时，`$_SERVER['SCRIPT_NAME']` 被记录为包含路径信息的完整字符串：`/tuzicms-master/index.php/article/group/id/2/" onmouseover=alert(/xss/) "`。
- **传递**：ThinkPHP 3.2 入口在 `Core/ThinkPHP.php` 中：
  ```php
  define('_PHP_FILE_', rtrim($_SERVER['SCRIPT_NAME'], '/'));
  ...
  define('PHP_FILE', _PHP_FILE_);
  define('__APP__', strip_tags(PHP_FILE));
  ```
  `rtrim` 只去尾部斜杠，`strip_tags` 只删除 `<...>` 标签，均不处理双引号、等号与空格，payload 原样留在 `__APP__` 常量中。
- **Sink**：URL 生成函数（`U()`/`url()` 的普通模式分支）用 `__APP__` 拼接模块/控制器/操作生成链接，模板把结果直接写进 `<a href="<?php echo $url;?>">` 之类的属性，未调用 `htmlspecialchars`。`"` 提前关闭 href，后面的 `onmouseover=alert(/xss/)` 成为事件属性，鼠标移上去即执行。
- **成立条件**：服务器/PHP 的 SCRIPT_NAME 包含 PATH_INFO（不同 SAPI 行为不同）；页面回显自身 URL（当前地址、面包屑、分页链接等）；输出点位于 HTML 属性上下文且未转义。
- 原文通过断点确认：`PHP_FILE`、`__APP__`、`__MODULE__` 的值都带有 payload，`strip_tags` 后的 `__APP__` 仍包含引号。

## 触发条件

- PHP 运行方式使 `$_SERVER['SCRIPT_NAME']` 包含请求路径（如 Apache CGI/FastCGI 带 PATH_INFO 的配置）。
- 应用把 `__APP__`/`PHP_FILE`/`SCRIPT_NAME` 拼进 HTML 属性且不转义。
- 攻击者能诱导受害者访问构造好的 URL（反射型 XSS）。

## 利用步骤

1. 请求 `index.php/<控制器>/<操作>/<参数>/" onmouseover=alert(/xss/) /`。
2. 观察返回页面中由 `__APP__` 生成的链接/当前地址回显，确认引号未被转义。
3. 通过链接把该 URL 发给受害者，悬停元素触发脚本；可替换为窃取 Cookie/发起后台操作的 payload。

## PoC

```http
GET /tuzicms-master/index.php/article/group/id/2/%22%20onmouseover=alert(/xss/)%20/ HTTP/1.1
Host: target
```

页面中生成的属性形如：

```html
<a href="/tuzicms-master/index.php/article/group/id/2/" onmouseover=alert(/xss/) "">...</a>
```

## 变体与关联

- 同类“服务器变量进模板”问题还有 Host 头注入、`PHP_SELF` 注入；`SCRIPT_NAME`/`PHP_SELF` 与 PATH_INFO 的包含关系取决于 SAPI，接入 CDN/WAF 后需重新验证。
- 框架侧修复方向参考 ThinkPHP 后续版本对 `__APP__` 的输出转义（`htmlspecialchars`）。

## 检测与防御

- 模板输出统一转义（`htmlspecialchars($url, ENT_QUOTES)`），属性值必须带引号并转义引号。
- 不把 `$_SERVER['SCRIPT_NAME']`/`PHP_SELF` 直接用于 HTML 输出或链接生成；需要时先按白名单/正则校验。
- Web 服务器关闭不需要的 PATH_INFO 回显或用 `REQUEST_URI` 解析出规范路径。
- 检测：URL 路径中出现 `"`、`'`、`onerror`、`onmouseover`、`alert(` 等模式；WAF 对 PATH_INFO 中的 HTML 属性注入关键字告警。
