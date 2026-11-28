---
id: web-generic-auth-csrf-token-login-bruteforce-recursive-grep
title: 一次性 CSRF token 保护的登录爆破：逐请求取 token（Python Session 循环 / Burp Grep-Extract + Recursive grep + 单线程 Pitchfork）
type: scenario
domain: web
path: web/generic/auth
technique: csrf-token-per-request-login-bruteforce
aliases:
- 带 token 的登录爆破
- user_token 爆破
- CSRF token 爆破
- 递归搜索爆破
- Recursive grep Intruder
- DVWA High Brute Force
tags:
- web
- auth
- bruteforce
- csrf
- token
- burp
- intruder
- dvwa
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V785
  verified_at: '2026-11-14T22:01:04+08:00'
  notes: 已对照原文核对：DVWA High user_token 每页刷新、先校验token再SQL、四参数username/password/Login/user_token、Python BeautifulSoup逐轮取token爆破（实测admin/password长度差异）、Burp Grep-Extract勾always+Recursive grep+单线程Pitchfork均与原文一致；Low的SQLi万能密码与Medium的GBK绕过按合并/未验证跳过合理。原文12张CSDN外链图未下载，无法逐图核对（文章文本已描述截图内容）；未执行PoC。
---

## 一句话结论

登录页每次渲染都生成新的 `user_token`（CSRF token）并要求随表单一起提交时，直接用静态字典多线程爆破会因 token 过期/不匹配全部失败；但 token 只在页面与会话之间做匹配，不是限速机制——只要按“GET 页面 → 解析出当前 token → 带着 token 提交一组口令 → 再从响应页面解析下一个 token”的**串行**流程（Python `requests.Session` 循环，或 Burp Intruder 的 Grep-Extract + Recursive grep + Pitchfork、线程数 1），token 就退化为每轮刷新的普通参数，爆破照常进行（DVWA High 实测 admin/password 被猜出）。

## 原理

- **CSRF token 的校验语义**：服务器在会话里保存一个随机值，渲染表单时写进隐藏字段（如 `user_token`）；提交时比较请求参数与会话中的值，不一致直接拒绝。DVWA High 的流程是先校验 token 再执行 SQL 查询，且每次页面渲染都会重新生成 token。
- **它挡不住串行脚本**：token 的获取与使用都在同一会话内、都由攻击者控制。用同一 `PHPSESSID` 先 GET 登录页拿到 token，再立即提交，就是一次合法请求；拿到响应后页面里又会有下一个 token。循环“取 token → 用 token”即可持续尝试字典口令。
- **必须串行、必须保持会话**：token 与 session 绑定，换 Cookie 会失效；token 一次性，多线程并发时后发的请求可能用的是已被前一请求消费掉的 token，导致大量“token 错误”假失败。因此 Burp Intruder 用 Pitchfork 配对“密码字典 + 运行时提取的 token”，线程数设为 1；脚本方案则在一个 `requests.Session` 里顺序循环。
- **两种实现路径**：
  - 脚本：`requests.Session` 自动保持 Cookie；`BeautifulSoup`（或正则）解析 `input[name=user_token]` 的 `value`；把 `username/password/Login/user_token` 作为参数提交；下一轮从响应页面重新解析 token（成功的登录响应通常不再有表单，需处理）。
  - Burp：对登录请求设置 Payload 位置（密码与 `user_token` 两处）；`Grep - Extract` 从响应中提取 `user_token=...` 的值为变量，并勾选 always 让每轮响应都重新提取；Intruder 选 Pitchfork，payload1 为密码字典，payload2 选 `Recursive grep` 引用提取值；线程数 1。
- **成功判定**：成功与失败响应在长度/状态码/跳转/页面内容上不同（DVWA 登录成功返回的页面长度与失败提示不同），按响应差异筛选，再手工复验。
- **边界**：CSRF token 只防御跨站伪造请求与“无脑并发爆破”，不防御脚本化的串行爆破；真正能阻止爆破的是服务端限速、失败锁定、验证码与 MFA（DVWA Impossible 级别即用失败锁定 + PDO 参数化）。若 token 与时间/一次性 nonce 强绑定导致每次请求只能尝试一个口令，仍然只是把速度降到串行，不改变可行性。

## 触发条件

- 登录接口没有有效的速率限制/失败锁定/MFA（或有可绕过的限速）。
- token 可从登录页 HTML 中稳定解析（隐藏 input、JS 变量或响应头），且与当前会话绑定。
- 攻击者能保持同一会话 Cookie 并串行发送请求。
- 有可用字典与已知用户名（或用户名可枚举/一并爆破）。
- 能区分成功与失败响应（长度、状态码、跳转、关键字）。

## 利用步骤

1. 用错误口令提交一次，抓包确认登录参数：`username`、`password`、`Login`、`user_token`（字段名因站点而异）。
2. 连续 GET 两次登录页，确认 `user_token` 每次不同、且提交旧 token 会被拒绝——确认是一次性/每页刷新的 token。
3. 选择实现：
   - Python：`requests.Session()` 登录页取 token → 带字典口令提交 → 从响应解析下一 token → 进入下一轮；打印每轮响应长度。
   - Burp：Grep-Extract 提取 token（always）→ Pitchfork 两个 payload（密码字典、Recursive grep 的 token）→ 线程 1 → 启动。
4. 按响应长度/状态码筛选出异常项，手工用该口令登录验证。
5. 命中后停止爆破，保存请求响应证据，避免触发锁定与告警。

## PoC

Python（最小化，DVWA 场景；字段名按目标调整）：

```python
import re
import requests

BASE = "http://target/vulnerabilities/brute/index.php"
s = requests.Session()
s.headers.update({"Cookie": "security=high; PHPSESSID=<你的会话>"})
s.get("http://target/login.php")          # 先登录主界面/建立会话

def get_token(html):
    m = re.search(r'name=["\']user_token["\']\s+value=["\']([0-9a-f]+)', html)
    return m.group(1) if m else None

html = s.get(BASE).text
for pwd in open("password.txt", encoding="utf-8"):
    token = get_token(html)
    if not token:
        print("no token, stop"); break
    r = s.get(BASE, params={"username": "admin", "password": pwd.strip(),
                            "Login": "Login", "user_token": token})
    print(len(r.text), pwd.strip())
    html = r.text                        # 响应里带下一个 token
```

Burp 配置（要点）：

```text
1) 登录请求中给 password 与 user_token 两个参数加 payload 标记
2) Settings -> Grep - Extract：提取 user_token 的值，勾选 always（每次响应重新提取）
3) Payloads：payload1 = 密码字典（Sniper 位置 1）
             payload2 = Recursive grep（引用第 2 步提取的变量，位置 2）
4) Attack type = Pitchfork；线程数 = 1（token 一次性，必须串行）
5) 按响应长度/状态码排序，长度不同的条目手工复验
```

DVWA High 实测：字典中 `password` 对应的响应长度与其余不同，手工验证登录成功（账号 admin）。

## 变体与关联

- **动态 payload 组合**：验证码场景用 captcha-killer-modified 作 Extension-generated payload、与密码字典 Pitchfork 配对（[[tools-burp-autodecoder-captcha-killer-pitchfork-encrypted-bruteforce]]）；前端加密口令用 autoDecoder 实时加密（同族工具链），本卡解决的是“token 每轮刷新”这一维度。
- **响应判读与 payload 变换**：[[web-generic-auth-login-bruteforce-response-payload]]（失败基线、长度/状态/关键字过滤、Base64/MD5/时间戳变换）；本卡的差异点在“token 的获取-使用循环”。
- **加密登录口爆破**：[[web-generic-auth-hybrid-rsa-aes-login-bruteforce]]（复刻前端 RSA+AES 加密）；与 token 可叠加出现。
- **限速/锁定绕过**：[[web-generic-auth-ip-lockout-reset-by-valid-login-pitchfork]]、[[web-generic-auth-login-rate-limit-bypass-cookie-xff]]；若站点还有锁定，需要与本卡串行流程组合。
- **其他一次性验证值**：2FA 验证码（[[web-generic-auth-2fa-code-bruteforce-macro-relogin-session-rule]]）、邮件/短信码爆破，思路同为“每轮重新获取有效值”。
- **反例（防御到位）**：失败锁定 + 参数化查询 + 统一错误提示（DVWA Impossible）使本卡流程失效。

## 检测与防御

- **检测**：同一会话/IP 在短时间内呈现“GET 登录页 → POST 登录”的高频循环；token 获取次数与提交次数接近 1:1；大量失败登录后仍持续；同一账号或用户名列表被逐一口令尝试。可按会话统计 token 请求频率与失败率做告警。
- **防御**：服务端限速与失败锁定（按账号+IP）、验证码、MFA；CSRF token 保持一次性并与会话绑定，但**不要把 token 当作防爆破手段**；统一失败响应，避免长度/文案差异泄露成功信号；对异常自动化流量做风控与封禁。
- **响应**：命中后立即改密、吊销会话、排查是否已有横向移动；审计日志中按 token 发放与失败登录序列定位爆破窗口。
