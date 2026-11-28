---
id: web-generic-waf-ngx-lua-truncated-args-body-inspection-bypass
title: ngx_lua_waf 检查范围截断绕过：GET/POST 参数只查前 100 个、body 只读前 4KB，payload 放到截断点之后即放行
type: scenario
domain: web
path: web/generic
technique: ngx-lua-waf-args-body-truncation-bypass
aliases:
- ngx_lua_waf 绕过
- lua waf 100 参数绕过
- get_uri_args 100 限制
- get_post_args 参数截断
- body 只检查 4k 绕过
- WAF 截断绕过
tags:
- waf-bypass
- ngx-lua-waf
- lua
- nginx
- truncation
- parser-differential
- parameter-pollution
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V849
  verified_at: '2026-11-16T06:49:30+08:00'
  notes: '已对照 10251 原文全文与 14 张图片核对（06.bin/11.bin 按 PNG 魔数识别后读取）：img 12 显示 lua-nginx-module 源码 max=NGX_HTTP_LUA_MAX_ARGS 且 #define NGX_HTTP_LUA_MAX_ARGS 100（MAX_HEADERS 亦 100），img 13 第 100 个参数 a100=/etc/passwd 被 403 拦截，img 14 第 101 个参数 a101=/etc/passwd 返回 200 ok，与卡片『前 100 个之外不检查』一致；img 06 POST a=''/etc/passwd'' 被 403 验证 body() 规则生效；body 仅读前 4KB（chunk_size=4096）出自原文 4.3.03 代码段与文字（原文未附 4KB 绕过截图，卡内按原文描述呈现）。ngx_lua_module 0.10.13 起返回 truncated 的表述与原文一致。组件环境版本（nginx 1.20.1/luajit 2.0.5/lua-nginx-module 0.10.9/ngx_lua_waf 0.7.2）为搭建环境非受影响区间，未设 affected_versions 正确。dedup 报告 duplicate 为自身入库后的自匹配，最近候选为 chunked/Content-Encoding/未知方法等 WAF body 检查绕过卡，机制不同，保留成立；dup-scan.json 无涉及本篇 pair。跳过项：畸形 multipart 绕过后缀检查——worker 指出正则选项含 i 使 form-datA 大小写变体不成立，判断正确；空值/~form-data 变体原文无后端落盘验证截图属半链，另一被引卡 php-content-disposition-parser-differential-waf-bypass 在 KB 中不存在（引证笔误，不影响跳过结论），已有 web-generic-file-upload-dotnet-multipart-parser-differential-waf-bypass 等覆盖同类解析差异，needs_extraction=false。'
---

## 一句话结论

ngx_lua_waf 通过 `ngx.req.get_uri_args()`/`ngx.req.get_post_args()` 取参数，这两个 API 默认最多返回 100 个参数，超过部分被静默丢弃；POST body 检查又只读取前 4096 字节。把恶意参数放在第 101 个之后、或把恶意 body 内容放在 4KB 之后，WAF 只检查截断范围内的“干净”数据并放行，而后端仍按完整请求解析并处理恶意内容。

## 原理

- `ngx.req.get_uri_args()` 与 `ngx.req.get_post_args()` 的 `max_args` 默认值为 100：请求参数数量超过 100 时，函数只返回前 100 个键值对，且旧版本不给出任何截断提示。ngx_lua_waf 的 `args()` 等函数遍历这些 API 的返回值做正则匹配，因此第 101 个及之后的参数根本不会进入规则匹配。
- 后端（nginx/PHP/应用框架）解析请求时并不会丢弃这些参数，恶意参数仍然生效；WAF 与后端的“参数集合”不一致，形成检查盲区。
- POST body 检查中，WAF 用 `sock:receive(chunk_size)` 读取请求体，`chunk_size` 固定为 4096（小于 Content-Length 时），随后只对这段数据做 multipart 识别与 `body()` 规则匹配；4KB 之后的内容 WAF 从未看到，但后端会完整读取并处理。
- 同类问题还存在于 `ngx.decode_args`、`ngx.resp.get_headers` 等带数量上限的 API；ngx_lua_module 0.10.13 起超限会额外返回 `truncated` 字符串，但 WAF 若只使用第一个返回值，仍会继续截断检查。
- 根因是“WAF 的检查数据源是完整请求的一个有界子集”，而攻击面是完整请求；任何有界读取（参数数、body 字节数、header 数）都可以用“把恶意数据放到边界之外”来绕过。

## 触发条件

- 目标部署 ngx_lua_waf（或基于 lua-nginx-module 的自研 WAF），且使用 `get_uri_args`/`get_post_args` 的默认 max_args 或类似有界 API。
- 后端接受同名重复参数/大量参数，且参数顺序或数量不影响业务取值（或业务取的是最后一个/指定键）。
- body 检查代码按固定长度读取请求体（如 4KB），后端没有同样的长度限制。
- 被放行的恶意请求本身确实能触发后端漏洞（注入、文件上传、命令执行等）。

## 利用步骤

1. 探测参数数量上限：构造 N 个无害参数并在末尾放一个会被 WAF 拦截的测试串（如 `select ... from`），二分 N 找到“第几个参数起不再被检查”（ngx_lua_waf 默认 100）。
2. 把恶意 payload 放到第 101 个及之后，前面 100 个参数全部使用无害值 ；确认 WAF 不再返回 403、后端仍能收到并处理恶意参数。
3. 对 body 检查：构造 Content-Length 大于 4096 的 POST 请求，前 4KB 用合法/无害内容填充，把 SQL 注入、命令执行或 webshell 内容放在 4KB 之后。
4. 若 WAF 对 multipart 上传做后缀检查，可把带危险后缀的文件部分放在 4KB 之后（或利用其只解析前 4KB 的 multipart 头），使 WAF 看不到 filename/扩展名。
5. 观察后端响应验证 payload 生效。

## PoC

```http
GET /?a1=1&a2=1&...&a100=1&x=1%20union%20select%201,2,3-- HTTP/1.1
Host: target
```

第 100 个参数是恶意串时返回 403；把同样的恶意串移到第 101 个，前 100 个全为 `1`，请求放行且后端执行。

body 截断示意：

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 5000

<前 4096 字节：无害填充>
<4096 之后：id=1 union select 1,user()-- >
```

## 变体与关联

- 变体：同类上限还包括 header 数量（`ngx.req.get_headers`）、response header 数量（`ngx.resp.get_headers`）、`ngx.decode_args` 解码参数数；只要是 WAF 侧有界、后端无界的集合都能套用。
- 变体：把恶意参数放在 WAF 与后端解析顺序不一致的位置（后端取最后、WAF 取前 100；或 HPP 参数污染）可扩大该盲区，参见 [[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]。
- 变体：body 检查长度截断与 chunked/Content-Encoding 编码绕过的共同点是“WAF 看到的数据形态与后端不同”，参见 [[web-generic-http-smuggling-chunked-waf-body-inspection-bypass]] 与 [[web-generic-http-smuggling-content-encoding-request-body-waf-bypass]]。
- 边界：后端如果同样限制参数数量/顺序（如只接受前 100 个、或框架拒绝过多参数），截断之外的数据不会生效；WAF 升级到检查 `truncated` 返回值并拒绝超限请求后该手法失效。

## 检测与防御

- 防御：WAF 侧检测到参数数量或 body 长度超过上限时直接拒绝（而不是截断后检查）；显式使用 `truncated` 返回值做决策。
- 防御：在 WAF 与后端之间统一请求解析视图（参数数量、重复参数合并规则、body 长度上限一致），或对超限请求做归一化拒绝。
- 检测：审计 ngx_lua_waf 规则中 `get_uri_args`/`get_post_args` 是否使用默认 max_args、body 读取是否固定 4KB；日志中参数数量接近 100/101 的请求、Content-Length 略大于 4096 且前段为填充的请求。
- 加固：ngx_lua_module 升级到 0.10.13+ 并处理 `truncated` 标记；对上传接口在业务层再次校验扩展名与内容，不依赖 WAF 的 multipart 解析结果。
