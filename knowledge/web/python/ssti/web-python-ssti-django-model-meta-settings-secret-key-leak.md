---
id: web-python-ssti-django-model-meta-settings-secret-key-leak
title: Django 模板注入经模型关系公共属性链读 settings.SECRET_KEY：source_field→opts→app_config→module.settings 绕过下划线限制
type: scenario
domain: web
path: web/python/ssti
technique: django-template-model-meta-settings-secret-key-leak
aliases:
- Django SSTI 读 SECRET_KEY
- source_field.opts.app_config.module.settings
- Django 模板下划线属性绕过
- picklecode SECRET_KEY
- Django 模板元数据链
tags:
- python
- django
- ssti
- template-injection
- secret-key
- model-meta
- credential-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V799
  verified_at: '2026-11-15T05:08:41+08:00'
  notes: 已对照原文与29图核对：图15 view.py 确为 django_engine.from_string('My name is ' + request.user.username) + template.render(None, request)；图16 settings 为 SESSION_ENGINE=signed_cookies、SESSION_SERIALIZER=core.serializer.PickleSerializer；图17 SECRET_KEY 与图18 页面回显 zs%o-mvuihtk6g4pgd+xpa&1hh9%&ulnf!@9qx8_y5kk+7^cvm 与卡内 PoC 完全一致；失败写法 _meta 两条与原文相同。公共属性链已在本地 Django 源码核实：ForeignObject.contribute_to_class 设置 self.opts=cls._meta、Options.app_config 为 property、AppConfig.module、ManyRelatedManager.source_field 均存在；但 Django 6 的 auth models 已不 import settings，链依赖 models 模块导入 settings（卡的边界已注明版本敏感性，原文 Code-Breaking 2018 环境成立）。dedup 复核：与 django-username-template-source-credential-leak 同入口但该卡直接读 ORM 字段，本卡为 _meta 封锁的公共属性链绕过并读 SECRET_KEY，新增成立；dup-scan 无涉及 pair。原文无受影响版本区间，未设 affected_versions；PoC 未本机复跑（本机 Django 版本与原文不同）。
---

## 一句话结论

Django 应用把用户可控内容（如用户名）直接拼进 `django_engine.from_string(...)` 的模板源时形成 SSTI；Django 模板禁止访问以下划线开头的属性，但可以通过模型关系管理器与字段的公共属性链 `request.user.groups.source_field.opts.app_config.module.settings` 绕过该限制，到达 User 模型所属 app 的 `models` 模块，读取模块级导入的 `settings.SECRET_KEY`，进而伪造签名 Cookie/session 或密码重置等依赖 SECRET_KEY 的凭证。

## 原理

- **入口**：`views.py` 中 `template = django_engine.from_string('My name is ' + request.user.username)`，登录用户的 `username` 被拼进 Django 模板源；攻击者注册/修改用户名为 `{{ ... }}` 表达式即可让 Django 模板引擎求值（SSTI）。`template.render(None, request)` 使用 RequestContext，模板中可直接引用 `request`。
- **Django 模板的限制**：模板变量解析拒绝以下划线开头的属性/方法（防止 `__class__`、`_meta` 等），因此常见的 `user.groups.model._meta.app_config...` 或 `user.user_permissions.model._meta...` 会被拦截，报无法解析。
- **公共属性替代链**：Django 模型/关系对象上存在等价的公开属性：
  - `request.user.groups` 是反向多对多关系管理器；
  - `.source_field` 是该关系的源字段（ForeignKey），不以下划线开头；
  - `.opts` 指向模型元数据对象（等价于 `_meta` 的公开别名）；
  - `.app_config` 是该模型所属应用的 AppConfig；
  - `.module` 是该应用的 `models` 模块；
  - 若该模块在文件顶部 `from django.conf import settings`，则 `module.settings` 就是全局 settings 对象；
  - 最后取 `.SECRET_KEY` 即项目密钥。
- **为什么成立**：Django 模板的属性访问只过滤名称以下划线开头的成员，这些公共属性各自合法且真实存在，串起来就绕过了对 `_meta` 的直接封锁；本质是「安全过滤只检查名字而非可达性」的沙箱逃逸。
- **拿到 SECRET_KEY 之后**：可伪造 Django 签名 Cookie、密码重置 token、signed_cookies 会话等。若项目配置 `SESSION_ENGINE='django.contrib.sessions.backends.signed_cookies'` 且 `SESSION_SERIALIZER` 指向自定义 PickleSerializer，则可在签名会话中放入 pickle 载荷；该路径的 pickle 黑名单绕过（如放行 `builtins.getattr`）已有独立卡覆盖，本条聚焦 SECRET_KEY 泄露这一环。

## 触发条件

- Django 应用存在 SSTI：用户可控输入被拼接进 `Engine.from_string`/`Template` 的模板源（如用户名、昵称、搜索词直接进模板）。
- User 模型所属应用的 `models` 模块在模块级导入了 `settings`（`from django.conf import settings`），且 Django 版本仍暴露 `source_field`/`opts`/`app_config` 这组公共属性（原文环境为 Code-Breaking 2018 系列，较老 Django；新版本可能调整）。
- 攻击者可控制用户名或其它进入模板的字段，并能访问渲染该模板的页面。
- 目标使用 SECRET_KEY 派生的签名机制（session、密码重置、签名 Cookie）作为信任边界。

## 利用步骤

1. 确认输入进入模板源：把用户名改为 `{{ 7*7 }}` 或 `{{ request }}`，页面渲染出 `49`/请求对象即存在 SSTI。
2. 尝试直接读 `_meta`（如 `{{ user.groups.model._meta.app_config }}`），确认被下划线限制拦截。
3. 改用公共属性链：把用户名设为
   `{{ request.user.groups.source_field.opts.app_config.module.settings.SECRET_KEY }}`，访问首页/个人页。
4. 页面输出即为 `settings.SECRET_KEY`（原文在本地 127.0.0.1:8000 的 `My name is ...` 页面中直接回显）。
5. 用泄露的 SECRET_KEY 伪造目标签名 Cookie/session；若使用 signed_cookies + PickleSerializer，结合既有 pickle 黑名单绕过卡构造序列化载荷；也可用于伪造密码重置 token 等。

## PoC

```django
{{ request.user.groups.source_field.opts.app_config.module.settings.SECRET_KEY }}
```

用户名被拼进模板源：

```python
template = django_engine.from_string('My name is ' + request.user.username)
return HttpResponse(template.render(None, request))
```

渲染结果（原文截图，本地复现）：

```text
My name is zs%o-mvuihtk6g4pgd+xpa&1hh9%&ulnf!@9qx8_y5kk+7^cvm
```

失败写法（被下划线限制拦截，仅作对比）：

```django
{{ user.groups.model._meta.app_config.module.admin.settings.SECRET_KEY }}
{{ user.user_permissions.model._meta.app_config.module.admin.settings.SECRET_KEY }}
```

## 变体与关联

- 变体：从 `request.user.user_permissions.source_field.opts...` 等其它关系进入；不同 Django 版本/模型可用的公共属性名不同，可在 debug 页逐层查看对象属性。
- 变体：拿到 SECRET_KEY 后伪造 Flask/Django 签名 Cookie、重置 token 或 signed_cookies 会话；若 `SESSION_SERIALIZER` 为 PickleSerializer，则结合 [[web-python-deserialization-restricted-unpickler-getattr-bypass]] 绕过黑名单达成 RCE。
- 关联：[[web-python-ssti-django-username-template-source-credential-leak]]（同属用户名拼模板源的 Django SSTI，但那条直接读 ORM 邮箱/密码，本卡是元数据链取 SECRET_KEY）、[[web-python-deserialization-bottle-signed-cookie-pickle-rce]]（同为签名 Cookie + pickle 的利用面）。
- 边界：Django 模板对下划线属性的限制在部分对象上可能通过其它公共别名绕过，但具体属性链随 Django 版本和模型定义变化；`module.settings` 仅在 models 模块导入 settings 时存在；未拿到 SECRET_KEY 前无法伪造签名数据。原文未给出受影响版本区间，Code-Breaking 2018 环境仅作测试。

## 检测与防御

- 检测：用户名/昵称等字段出现 `{{`、`request.user`、`source_field`、`opts`、`app_config`、`SECRET_KEY` 等关键字；模板渲染结果中出现settings 密钥样式的高熵字符串；用户注册后立即访问首页/个人页的异常模式。
- 防御：不要拼接用户输入到模板源，使用 `Template` 静态文件 + 变量插值，或对用户名做白名单字符（字母数字下划线）校验；关闭不必要的 `Engine.from_string` 动态模板。
- 防御：SECRET_KEY 不放入可经模板/序列化访问的模块全局；定期轮换 SECRET_KEY；对 signed_cookies 会话使用 JSONSerializer（默认）并避免自定义 PickleSerializer；限制用户名字符集与长度。
- 加固：升级 Django 并关注模板属性访问限制的变化；对 SSTI 做 WAF 规则（`{{`、`}}`、`_meta`、`source_field`），但需注意变体绕过。
