---
id: web-php-deserialization-destruct-echo-reflected-xss
title: PHP 反序列化魔术方法回显反射型 XSS：__destruct/__toString 把攻击者控制的属性直接输出到页面
type: scenario
domain: web
path: web/php/deserialization
technique: php-unserialize-magic-method-echo-xss
aliases:
- PHP 反序列化 XSS
- unserialize 魔术方法 XSS
- __destruct echo XSS
- PHP 对象注入 XSS
- 反序列化输出属性
tags:
- web
- php
- deserialization
- object-injection
- xss
- magic-method
- unserialize
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V785
  verified_at: '2026-11-14T22:03:17+08:00'
  notes: 已对照content.md核对：serialize格式O:1:"S":...、__destruct echo $this->test、payload O:1:"S":1:{s:4:"test";s:29:"<script>alert(/xss/)</script>";} 与原文一致（长度29核对无误）；与既有destruct-tostring-get-invoke-call-user-func/destruct-tostring-set-invoke-pop-system（RCE链）及native-class-error-exception-tostring-xss（内置类）非同一链。原文6张截图为CSDN外链未下载，无法逐图核对；未执行PoC。
---

## 一句话结论

当应用把用户可控输入直接交给 `unserialize()`，且反序列化出的类在 `__destruct()`、`__toString()`、`__wakeup()` 等魔术方法里把某个属性 `echo`/`print` 出来（未做 HTML 转义）时，攻击者构造同名类的序列化字符串、把该属性填成 `<script>...`，对象销毁/字符串化时脚本就被写进响应，形成反射型 XSS。整条链不需要 POP gadget，也不需要 RCE——**反序列化只是“让攻击者控制对象属性”的手段，sink 是魔术方法里的输出函数**。

## 原理

- **序列化格式可完全由字符串描述**：`O:1:"S":1:{s:4:"test";s:7:"pikachu";}` 依次表示“对象、类名长度 1、类名 S、1 个属性、属性名长度 4 的 test、值长度 7 的 pikachu”。`unserialize()` 按字符串重建对象并为属性赋值，不校验数据来源；因此属性值完全由攻击者决定。
- **魔术方法自动执行**：对象在脚本结束/被销毁时触发 `__destruct()`；对象被当作字符串使用（拼接、echo）时触发 `__toString()`；反序列化还原对象后立即触发 `__wakeup()`。若这些方法内部执行 `echo $this->test;`，攻击者控制的属性值就直接进入 HTTP 响应。
- **为什么成立**：sink 是输出而非命令执行，所以危害是客户端脚本注入；但入口是服务端反序列化，攻击载荷藏在序列化字符串里，普通 XSS 过滤器若只检查 URL/表单明文参数可能漏掉。原文章节里类的 `__destruct()` 只是 `echo $this->test;`，没有 `htmlspecialchars`，因此 `test` 属性填 `<script>alert(/xss/)</script>` 即触发。
- **与 POP 链的区别**：POP 链靠魔术方法调用其它对象的方法最终到命令执行/文件操作 sink；本场景只需要一个“魔术方法回显属性”的类，是对象注入最直接、最低门槛的利用形式。若回显发生在写日志/数据库再展示的路径上，则升级为存储型 XSS。
- **类必须先存在**：`unserialize()` 只会实例化当前进程已定义（或可 autoload）的类；攻击者要利用的是应用自身代码里带输出型魔术方法的类，或内置类（见关联卡）。

## 触发条件

- 用户可控数据进入 `unserialize()`（GET/POST/Cookie/缓存/队列等），没有 `allowed_classes` 白名单或白名单包含可利用类。
- 应用（或可 autoload 的依赖）中存在魔术方法输出属性的类，且输出未转义。
- 受害者能访问触发点对应的页面/响应（反射型），或输出被持久化后由他人查看（存储型）。
- 序列化字符串中的长度字段必须精确匹配，否则 `unserialize` 失败。

## 利用步骤

1. 找到 `unserialize()` 入口与目标类定义，确认魔术方法把哪个属性输出、是否转义。
2. 在本地写同结构类并实例化，把属性设为 XSS 载荷，`serialize()` 得到 payload（不要手算长度，容易错）。
3. 将 payload 作为参数提交；如目标对输入做了 URL 编码/Base64 等外层包装，按同样方式编码。
4. 观察响应中是否出现未转义的 `<script>`；成功则浏览器执行。
5. 需要持久化时，找把该属性写入数据库/日志并在后台展示的路径，形成存储型 XSS。

## PoC

本地生成 payload：

```php
<?php
class S {
    public $test = "<script>alert(/xss/)</script>";
}
echo serialize(new S());
// O:1:"S":1:{s:4:"test";s:29:"<script>alert(/xss/)</script>";}
```

目标侧漏洞代码（示意）：

```php
<?php
class S {
    var $test = "pikachu";
    function __destruct() {
        echo $this->test;          // sink：未转义输出攻击者属性
    }
}
@$unser = unserialize($_GET['test']);
```

提交：

```text
GET /vuln.php?test=O:1:"S":1:{s:4:"test";s:29:"<script>alert(/xss/)</script>";}
```

预期：页面响应体包含 `<script>alert(/xss/)</script>` 并执行。若类用 `__toString`，则需让对象进入字符串上下文（如 `echo $obj;`）才触发。

## 变体与关联

- **魔术方法变体**：`__toString()`（字符串化时输出）、`__wakeup()`（反序列化立即输出）、`__sleep()`（序列化前，通常不用于输出）。属性为 `private/protected` 时序列化键名含 `\0类名\0属性名`，构造时需带上不可见字符。
- **内置类 XSS**：`Error`/`Exception` 的 `__toString` 也可把攻击者控制的 message 输出成 XSS，见 [[web-php-native-class-error-exception-tostring-xss]]。
- **对象注入的其它出口**：同一入口可改接 POP 链到文件读取/RCE（[[web-php-deserialization-destruct-set-tostring-get-isset-call-invoke-eval]] 等）；Phar 元数据可在文件操作时触发反序列化（[[web-php-deserialization-phar-invoke-arbitrary-method-simplexml-xxe]]）。
- **检测绕过**：序列化字符串常以 `O:`/`a:` 开头，WAF 若只拦 `unserialize` 关键字或明文 `<script>`，可用 Base64/URL 编码外层包装或十六进制 `\53` 类名转义（见反序列化大小写/转义卡）。

## 检测与防御

- **代码审计**：搜索 `unserialize(` 的入参是否来自请求；追踪带输出型魔术方法（`echo`/`print`/`printf` 属性）的类；检查 `htmlspecialchars`/`htmlentities` 是否覆盖这些输出。
- **防御**：不要对用户输入调用 `unserialize`，改用 JSON；必须用时设置 `allowed_classes` 白名单；魔术方法内输出一律转义；对输出页统一编码并配置 CSP 降低 XSS 影响。
- **检测**：请求参数出现 `O:`/`a:` 等序列化特征、`<script>` 出现在序列化属性值中；响应体出现从未在模板中定义的脚本片段；WAF/日志对 `unserialize` 入口做重点审计。
