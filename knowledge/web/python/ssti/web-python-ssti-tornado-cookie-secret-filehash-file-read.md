---
id: web-python-ssti-tornado-cookie-secret-filehash-file-read
title: Tornado SSTI 泄露 cookie_secret 后伪造 filehash：按 md5(cookie_secret+md5(filename)) 计算签名读取任意文件
type: scenario
domain: web
path: web/python/ssti
technique: tornado-handler-settings-cookie-secret-filehash-forge
aliases:
- easy_tornado
- handler.settings 泄露 cookie_secret
- Tornado filehash 伪造
- md5(cookie_secret+md5(filename))
- Tornado 任意文件读取
- cookie_secret 签名伪造
tags:
- python
- ssti
- tornado
- cookie-secret
- file-read
- hash-forgery
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V756
  verified_at: '2026-11-14T13:45:09+08:00'
  notes: 已对照原文与全部42张图核对：图27 三提示文件 /flag.txt、/welcome.txt、/hints.txt；图28 {{1*2}} 回显 2；图29 /error?msg={{handler.settings}} 回显 cookie_secret=40ab5ed8-4c6f-4e2f-b92e-1fda29e82f4d；图30 python 脚本得 filehash=0e68f61488cca5aad0677cad0f8b8e8e；图31 /file?filename=/fllllllllllllag&filehash=... 得 flag{44570899-653f-48eb-be17-2f57febc0580}，均与卡片一致（已把卡片中「0x03」改写为三个提示文件的明确表述）。dedup 唯一 duplicate 为卡片自身（已入库），dup-scan 无涉及 pair；9 条 wikilink 目标均存在。未验证点：未复现目标实例。
---

## 一句话结论

Tornado 模板注入页面若提供了一个按 `md5(cookie_secret + md5(filename))` 校验 `filehash` 的文件读取路由，攻击者可用 `{{handler.settings}}` 在模板中直接读出应用设置里的 `cookie_secret`，再离线计算目标文件的 filehash，构造 `?filename=/目标路径&filehash=...` 即可读取任意文件（原文读取 `/fllllllllllllag` 取得 flag）。

## 原理

- **SSTI 上下文暴露 settings**：Tornado 的 `render` 会把 `handler`（`RequestHandler`）放入模板命名空间，`handler.settings` 即 `self.application.settings`；应用通常把 `cookie_secret` 放在 settings 中（用于签名 Cookie）。用户输入进入模板源码时，`{{handler.settings}}` 会直接输出整个配置字典（原文回显含 `cookie_secret`）。
- **文件读取的签名设计**：该应用的文件接口用 `filehash = md5(cookie_secret + md5(filename))` 作为访问签名——以 `cookie_secret` 为密钥对文件名做「密钥前缀哈希」。正常逻辑是只有知道 secret 的服务端能生成合法 filehash，从而阻止任意文件读取。
- **为什么会被攻破**：密钥 `cookie_secret` 本应保密，却被模板上下文原样暴露；拿到 secret 后签名不再是秘密，攻击者对任意 `filename` 计算内层 md5、再与 secret 拼接计算外层 md5，即可伪造 filehash。签名方案的安全性完全依赖 secret 的保密性，一旦泄露则等同于无校验。
- **链路要素**：`/flag.txt`、`/welcome.txt`、`/hints.txt` 三个提示文件合计给出三条信息——flag 位于 `/fllllllllllllag`、`render`（提示模板注入）、`md5(cookie_secret+md5(filename))`（校验算法）；先 `{{1*2}}` 确认表达式求值（回显 2），再 `{{handler.settings}}` 拿 secret，最后按公式算 filehash 读取目标文件。
- **与 Tornado 其他 SSTI 利用的区别**：`{% import os %}{{os.system(...)}}` 直接 RCE；本卡是「SSTI 只用于泄露配置」的只读利用，适用于模板/上下文被限制到不能直接 import/调用命令、但 handler 对象仍可访问的场景。

## 触发条件

- Tornado 应用把用户输入作为模板源码渲染（SSTI），且上下文含 `handler`/`request`（Tornado `render` 默认包含）。
- 应用设置中暴露 `cookie_secret`（默认常见），且存在基于该 secret 的文件签名读取端点（如 `file?filename=&filehash=`）。
- 目标文件路径已知或可猜测（原文提示 `/fllllllllllllag`）。
- 页面/接口未禁用 `{{ }}` 表达式或对 handler 访问做限制；WAF 未拦截 `handler.settings` 特征。

## 利用步骤

1. 寻找模板注入点与文件接口：页面提示 render；请求 `?msg={{1*2}}`，回显 2 说明表达式执行。
2. 泄露配置：请求 `?msg={{handler.settings}}`（或 `{{handler.application.settings}}`），在返回字典中找到 `cookie_secret`（原文为 `40ab5ed8-4c6f-4e2f-b92e-1fda29e82f4d`）。
3. 计算签名：内层 `s1 = md5(filename)`，外层 `filehash = md5(cookie_secret + s1)`（均为小写 hex）。
4. 构造读取请求：`/file?filename=/fllllllllllllag&filehash=<计算值>`，响应即为目标文件内容。
5. 拿到 Cookie 签名能力时，还可进一步伪造 Tornado `set_secure_cookie` 生成的会话/身份 Cookie。

## PoC

```text
# 1) 确认 SSTI
GET /error?msg={{1*2}} HTTP/1.1
→ 回显 2

# 2) 读取应用设置，泄露 cookie_secret
GET /error?msg={{handler.settings}} HTTP/1.1
→ {'autoreload': True, 'compiled_template_cache': False,
   'cookie_secret': '40ab5ed8-4c6f-4e2f-b92e-1fda29e82f4d'}

# 3) 离线计算 filehash
import hashlib
filename = '/fllllllllllllag'
secret   = '40ab5ed8-4c6f-4e2f-b92e-1fda29e82f4d'
inner = hashlib.md5(filename.encode()).hexdigest()
filehash = hashlib.md5((secret + inner).encode()).hexdigest()
# → 0e68f61488cca5aad0677cad0f8b8e8e

# 4) 读取任意文件
GET /file?filename=/fllllllllllllag&filehash=0e68f61488cca5aad0677cad0f8b8e8e HTTP/1.1
→ flag{...}
```

## 变体与关联

- **secret 来源变体**：`handler.settings`、`handler.application.settings`、错误页/调试信息、`settings` 中的数据库/Redis 凭据；拿到 secret 后可伪造 Tornado 安全 Cookie（会话/身份），见 `[[web-python-ssti-tornado-application-router-arbitrary-call-memshell]]` 中配置泄露部分。
- **Tornado SSTI 其他利用**：直接 RCE 见 `[[web-python-ssti-tornado-import-os-system-rce]]`；取参与无回显见 `[[web-python-ssti-tornado-handler-request-bypass-echo]]`；路由注册内存马见 `[[web-python-ssti-tornado-application-router-arbitrary-call-memshell]]`。
- **同类「模板泄露签名密钥」**：Jinja2/Flask 中泄露 `config`/`SECRET_KEY` 后伪造 Flask session，见 `[[web-python-ssti-jinja2-flask-globals-rce]]`、`[[web-python-ssti-jinja2-adjacent-literal-flask-session-forge]]`；思路一致——密钥在模板上下文可达。
- **签名算法边界**：filehash 只是「secret 前缀 + md5(filename)」的密钥哈希，不是 HMAC；若应用改用 HMAC 且 secret 仍泄露，同样可伪造，因此根因仍是 SSTI/配置泄露而非算法细节。

## 检测与防御

- 检测：模板参数中出现 `handler.settings`、`handler.application.settings`、`{{` 表达式特征；文件接口出现 filename 指向敏感路径且 filehash 与正常业务不符的请求；同一来源先探测模板求值再访问文件接口的行为链。
- 防御：禁止用户输入进入 Tornado 模板源码（模板固定、变量仅作为数据传入）；审计 `render_string`/`Template(...).generate` 的输入来源。
- 防御：不要用 `cookie_secret` 之类全局密钥直接派生文件访问签名；为文件读取使用独立密钥/短期 token，并做路径白名单与权限校验（只允许读取业务目录）。
- 防御：定期轮换 `cookie_secret`；WAF/RASP 监控 `handler.settings`、`__import__`、`os.system` 等模板注入特征；最小权限运行进程，限制敏感文件可读性。
