---
id: ctf-web-http-response-header-flag-setcookie-hint
title: CTF 响应头信息泄露：Set-Cookie 指向 cookie.php，flag 直接藏在 HTTP 响应头
type: scenario
domain: ctf
path: ctf/web
technique: http-response-header-flag-disclosure
aliases:
- 响应头藏 flag
- Set-Cookie 提示 cookie.php
- 查看 HTTP 响应头找 flag
- CTF cookie 题
tags:
- ctf
- web
- info-disclosure
- http-header
- set-cookie
- recon
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V766
  verified_at: '2026-11-14T15:46:00+08:00'
  notes: '已对照原文与图06/07核对：首页响应头确有 Set-Cookie: look-here=cookie.php（图06），访问 /cookie.php 后响应头含 flag: cyberpeace{...}（图07），与卡一致。注意原文正文写的 flag 值与图07 截图值不同（正文 6504b9e7...，截图 9f9e1914...），卡内用占位符未引用具体值，不影响。未验证点：未复跑；CTF 环境无组件版本；frontmatter 无 sources/source。'
---

## 一句话结论

页面正文没有 flag 时，`Set-Cookie` 等响应头可能给出下一步路径（如 `look-here=cookie.php`）；访问该路径再读响应头，flag 常以自定义响应头（如 `flag:`）形式直接返回。

## 原理

- HTTP 响应由状态行、响应头和响应体组成，浏览器页面只渲染响应体；大多数用户只看页面，不看响应头，CTF 出题人因此常把提示或 flag 放进响应头。
- `Set-Cookie: look-here=cookie.php` 的本意是让浏览器保存一个 cookie，但它的值被当作“下一步去哪”的提示；访问 `/cookie.php` 后，响应头中出现 `flag: cyberpeace{...}`。
- 为什么成立：响应头对客户端完全可见，DevTools 网络面板、Burp、`curl -i` 都能读出；把秘密放进响应头只是“没人会看”的隐蔽性，不是访问控制。若中间代理/日志记录响应头，还会扩大泄露面。

## 触发条件

- 页面渲染内容无 flag，但响应头里存在 `Set-Cookie` 或自定义头的提示；
- 能查看完整 HTTP 响应头（浏览器 DevTools、Burp、curl 均可）。

## 利用步骤

1. 打开 DevTools 的 Network 面板，刷新首页，查看该请求的 Response Headers。
2. 发现 `Set-Cookie: look-here=cookie.php`，把值当作路径访问 `/cookie.php`。
3. 继续查看 `/cookie.php` 的 Response Headers，读取 `flag:` 头中的 flag。

## PoC

```bash
# 看首页响应头，发现 Set-Cookie 提示
curl -si 'http://target/' | sed -n '1,20p'
# Set-Cookie: look-here=cookie.php

# 访问提示的路径，flag 在响应头里
curl -si 'http://target/cookie.php' | sed -n '1,20p'
# flag: cyberpeace{...}
```

## 变体与关联

- 变体：flag 可放在 `X-Flag`、`X-Debug`、`Location`、`Server` 等任意响应头；`Set-Cookie` 的值也可能本身是 Base64/密文，需要先解码。
- 变体：提示也可能出现在响应体注释、隐藏元素或 `robots.txt` 中，需一起检查。
- 关联：[[pentest-recon-html-hidden-element-source-credential-leak]]（响应体源码/隐藏元素泄露凭据）、[[code-analysis-reverse-anti-debug-js-devtools-shortcut-bypass]]（页面禁用右键时仍打开 DevTools 的方法）。

## 检测与防御

- 检测：响应头中出现 `flag`/`secret`/`token` 等敏感值；真实业务中属信息泄露，可被代理、日志与缓存记录。
- 防御：敏感数据不放进响应头与 `Set-Cookie`；调试头在发布时移除；反向代理注意缓存与日志脱敏。
