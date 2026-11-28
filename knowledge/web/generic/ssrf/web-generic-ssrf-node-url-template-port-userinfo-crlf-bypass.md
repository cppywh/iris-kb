---
id: web-generic-ssrf-node-url-template-port-userinfo-crlf-bypass
title: Node.js URL 模板拼接 SSRF：端口尾接数字、@ userinfo 改写 host、%0d%0a 解析剥离三种逃逸
type: scenario
domain: web
path: web/generic/ssrf
technique: node-url-template-concat-ssrf
aliases:
- URL 模板拼接 SSRF
- SSRF 端口数字拼接
- '@ userinfo SSRF 绕过'
- '%0d%0a URL 解析剥离'
- new URL 校验绕过
tags:
- ssrf
- nodejs
- express
- url-parser
- userinfo
- crlf
- filter-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V822
  verified_at: '2026-11-15T16:01:48+08:00'
  notes: 已对照原文与 17 张图核对：public.js 模板 http://localhost:${private1Port}${path}、hostname==localhost 校验、private1Port=1001/private2Port=10011 的代码截图一致；path=1/flag 端口尾接与 %0d%0a1/flag 均有回显 flag 截图，@localhost:10011/flag 为原文等价替代解（已据此修正卡内『三种均读回 flag』措辞）；无版本信息未填 affected_versions
---

## 一句话结论

服务端把用户输入直接拼进 URL 模板 `http://localhost:${port}${path}` 再交给 `new URL()` 时，同一段 `path` 可以改出三种越权访问内网的方式：`1/flag` 让数字并入端口、`@localhost:PORT/flag` 利用 userinfo 把前缀变成用户名、`%0d%0a1/flag` 借 WHATWG URL 解析器剥离换行符绕过“首字符不能是数字”的检查；三种都能让仅监听在本机的服务被 SSRF 访问（原文用于读取内部 /flag 路由）。

## 原理

- **脆弱模式**：Node/Express 代码形如 `const url = \`http://localhost:${private1Port}${path}\`; const parsedUrl = new URL(url);`，然后只校验 `parsedUrl.hostname === 'localhost'` 并发起 `http.get(parsedUrl.href)`。`path` 紧贴在端口数字之后，没有任何分隔符或转义。
- **端口数字拼接**：`path` 以数字开头时，数字会接在前一个端口后面：`1001` + `1/flag` = `http://localhost:10011/flag`，端口从 1001 变成 10011（原文恰好内部第二个服务监听 10011），hostname 仍是 localhost，校验通过。根因是字符串模板把用户输入当作端口字面量的一部分。
- **@ userinfo 改写 host**：RFC 3986 的 authority 结构是 `[userinfo@]host[:port]`，最后一个 `@` 之前全部是 userinfo。`path=@localhost:10011/flag` 时 URL 变成 `http://localhost:1001@localhost:10011/flag`，解析结果 userinfo=`localhost:1001`、host=`localhost:10011`；`parsedUrl.hostname` 仍是 `localhost`，通过校验，实际连接的是 `localhost:10011`。
- **%0d%0a 解析剥离**：目标防护只检查“path 第一个字符不能是数字”，直接发 `1/flag` 被拦。发送 `%0d%0a1/flag`，Express 查询串解析后得到真实字符 `\r\n1/flag`，校验看到的第一个字符是 `\r`（非数字）而放行；WHATWG URL 规范要求解析前移除所有 ASCII 制表符/换行（U+0009/U+000A/U+000D），`new URL()` 把 `\r\n` 剥掉后得到 `http://localhost:10011/flag`。根因是校验器和解析器对同一字符串的归一化规则不一致。
- **为什么能形成 SSRF**：内部服务只绑定 localhost，外部不可达；但服务端进程可以访问 localhost，且攻击者能控制最终 URL 的端口与路径，从而读取仅本机可见的接口数据。

## 触发条件

- 应用用字符串模板把用户输入直接拼进 URL（尤其紧邻 host/port），再交给 WHATWG `URL`/`fetch`/`http.get` 请求。
- 校验只做 hostname 相等、首字符/正则等表面检查，没有对解析后的端口/用户名信息做白名单。
- 目标内网或本机存在可被服务进程访问的服务（本例为仅监听 127.0.0.1 的内部端口与 /flag 路由）。
- 攻击者能控制 `path` 参数（GET/POST 均可）。

## 利用步骤

1. 找 URL 模板拼接点：观察形如 `http://localhost:${port}${userInput}` 的代码或行为，确认 hostname 校验存在但端口/路径可控。
2. 正常请求（如 `path=/`）确认可回显内网响应。
3. 端口拼接：若已知/可推测内部端口为当前端口尾部追加数字（本例 1001→10011），提交 `path=1/flag` 访问内部 /flag。
4. userinfo 绕过：提交 `path=@localhost:10011/flag`，让原 `localhost:1001` 变成 userinfo，实际 host 为 localhost:10011。
5. 首字符过滤绕过：若代码拒绝以数字开头的 path，提交 `path=%0d%0a1/flag`，利用 WHATWG 剥离 CR/LF 得到同样的 `1/flag`。
6. 读取内部服务响应；可按内部端口/路由枚举扩大目标。

## PoC

漏洞代码核心（原文环境）：

```js
const path = req.query.path
const url = `http://localhost:${private1Port}${path}`   // private1Port = 1001
const parsedUrl = new URL(url)
if (parsedUrl.hostname !== 'localhost') {
    res.send('sorry, you can only talk to localhost')
} else {
    http.get(parsedUrl.href, ssrfRes => { /* 回显内网响应 */ })
}
```

三种 payload 与解析结果：

```text
# 1) 端口数字拼接
path=1/flag
=> http://localhost:10011/flag

# 2) @ userinfo 改写 host
path=@localhost:10011/flag
=> http://localhost:1001@localhost:10011/flag
   userinfo = localhost:1001, host = localhost:10011

# 3) %0d%0a 绕过首字符过滤（真实字符 \r\n1/flag，URL 解析时被剥离）
path=%0d%0a1/flag
=> http://localhost:10011/flag
```

原文用上述方式访问仅本机的内部服务（第二个服务监听 10011，暴露 /flag 路由）：`1/flag` 与 `%0d%0a1/flag` 均有成功读回 flag 的截图，`@localhost:10011/flag` 为原文给出的等价替代解法，三种逃逸均可完成 SSRF。

## 变体与关联

- 变体：`path` 里还可放 `#`/`?` 截断后续模板内容、放 `\`（部分解析器等价 `/`）改变路径语义，具体取决于模板位置。
- 关联：[[web-generic-ssrf-url-userinfo-prefix-allowlist-bypass]]（`user:pass@host` 绕过前缀白名单的同族 @ 解析问题；本卡是模板拼接 + 端口位置，使用面不同）；[[web-generic-ssrf-url-parser-differential-allowlist-bypass]]（校验器与执行器 URL 解析差异的通用模型，本卡的 %0d%0a 是 WHATWG 归一化差异实例）；[[web-generic-crlf-python-urllib-status-line-request-splitting-ssrf]]（URL 中 CRLF 的另一类利用）。
- 边界：把输入用 `new URL(path, base)` 或 `url.resolve` 正确拼接、并校验解析后的 hostname+port+userinfo 时，上述手法失效；内部无敏感服务或无回显时危害降低。

## 检测与防御

- 防御：不要用字符串模板拼 URL；用 `new URL()` 先解析固定 base，再显式设置 `pathname`/`search`，并对目标 host、port 做白名单；拒绝输入中的控制字符（`\r`、`\n`、`\t`、U+000C 等）、`@` 与异常端口。
- 检测：请求参数中出现 `@localhost`、`%0d%0a`、`%0a`、端口后紧跟数字等组合；服务端出站连接内网仅本机端口、短时间扫描多个端口；URL 解析结果与原始字符串不一致的告警。
- 加固：出站网络最小权限（仅允许业务需要的目标），禁止访问本机管理端口；对回显内网响应的接口做审计。
