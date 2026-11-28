---
id: web-generic-ssrf-host-case-blacklist-ftp-credential-file-read
title: SSRF 主机黑名单大小写绕过 + ftp:// 凭据链：复用「URL 上传」接口读取内部页面、FTP 文件与 SSH 私钥
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-host-case-blacklist-ftp-credential-file-read
aliases:
- 上传 URL 接口 SSRF
- admin.forge 大小写绕过
- aDmin.forGe
- ftp SSRF 读文件
- SSRF 读取 SSH 私钥
- 主机黑名单大小写
tags:
- ssrf
- blacklist-bypass
- hostname
- ftp
- file-read
- ssh-key
- upload
- response-reflection
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V848
  verified_at: '2026-11-16T06:45:07+08:00'
  notes: 已对照原文与全部61图核对（图1-22）：图11/12 黑名单提示 URL contains a blacklisted address!、图13 大小写 aDmin.forGe.htb 上传成功、图14 响应包泄露 Admin Portal(/announcements,/upload)、图15 announcements 明文 FTP 凭据 user:heightofsecurity123! 与 ?u=<url> 用法、图16/17 POST url=...ftp://user:pass@FORGE...&remote=1 二级SSRF取目录列表(user.txt)、图18-20 读取 .ssh/id_rsa 并保存、图21/22 ssh -i 登录 user@forge 10.10.11.111 均一致。dedup复核：与 scheme 大小写卡、urlopen 无校验头像卡、ftp PASV 卡、wget 简写外带卡为related非同链；dup-scan 无 pair。原文无组件版本区间。未验证点：未复跑。
---

## 一句话结论

「上传远程图片」接口对 URL 做主机黑名单（拒绝 `admin.forge.htb`），但校验按字面量大小写敏感、底层 DNS/HTTP 解析却大小写不敏感，提交 `aDmin.forGe.htb` 即绕过；随后用该 SSRF 读取仅允许本机访问的内部 admin 站点，从 `/announcements` 页面拿到 FTP 账号与 `?u=<url>` 上传用法，再用 `ftp://user:pass@host` 让服务端列目录、读取 `.ssh/id_rsa`，内容随“上传的图片”返回，最终用私钥 SSH 登录主机。

## 原理

- **主机名大小写不敏感、黑名单匹配敏感**：DNS 与 HTTP 的 Host 处理对域名大小写不敏感（RFC 4343/3986），`aDmin.forGe.htb` 与 `admin.forge.htb` 解析到同一虚拟主机；而黑名单如果只做原始字符串比较/包含判断，就会漏掉大小写变体。这是本链的入口绕过的全部原因。
- **SSRF 的信任边界错位**：内部 Vhost `admin.forge.htb` 对普通客户端返回「Only localhost is allowed!」，说明它按来源地址限制；而“上传远程图片”的后端请求由服务器自己发出，天然满足 localhost 限制，等于把内部站点的访问权借给了攻击者。
- **响应回显通路**：上传接口拉取 URL 内容后当作图片存储并返回可访问的 `/uploads/<id>` 地址（HTML 也会被存下，浏览器显示“图片损坏”但内容可取），因此这不是盲 SSRF，而是可回读的 SSRF。
- **内部页泄露凭据**：SSRF 取回的 `/announcements` 页面明文写着内部 FTP 的账号口令（`user:heightofsecurity123!`）以及“上传接口支持 ftp/ftps/http/https，用 `?u=<url>` 传入”的说明——把下一跳的凭据和用法一起交了出来。
- **ftp:// 让 SSRF 变成任意文件读取**：后端 HTTP 客户端支持 ftp 协议，`?u=ftp://user:pass@FORGE.xxx/` 会连接 FTP 并返回目录列表；把路径换为 `.ssh/id_rsa` 即读到用户私钥。FTP 凭据对应的正是目标机器上的用户目录，因此可直接用于 SSH 登录。
- **为什么成立**：黑名单不是白名单，没有在解析后归一化 host 再比对；内部服务信任“服务器自己”的来源；敏感凭据被内部页面明文展示；FTP 与 SSH 使用同一账号体系。

## 触发条件

- 存在“从 URL 上传/抓取”类功能，且对目标 URL 使用黑名单（尤其大小写敏感的主机名匹配），后端客户端支持 `ftp://` 等非 HTTP 协议。
- 内部存在仅允许本机访问的 Vhost/服务，且其页面包含凭据或敏感说明。
- 服务器可访问内部 FTP，且 FTP 账号与系统/SSH 账号复用。
- 用户家目录存在可读的 `.ssh/id_rsa`，SSH 允许公钥登录。

## 利用步骤

1. 打开正常“Upload from url”功能，提交 `http://admin.forge.htb/`，收到「URL contains a blacklisted address!」，确认存在主机黑名单。
2. 用大小写变体提交 `http://aDmin.forGe.htb/`，上传成功并返回 `/uploads/<id>`；访问该地址（或抓上传响应包）取回内部页面 HTML，确认绕过并看到 Admin Portal 链接（`/announcements`、`/upload`）。
3. 以同样方式 SSRF 取回 `http://aDmin.forGe.htb/announcements`，在 HTML 中读到 FTP 账号口令与 `/upload?u=<url>` 用法。
4. 构造二级 SSRF：`url=http://aDmin.forGe.htb/upload?u=ftp://user:heightofsecurity123!@FORGE.xxx/`，从返回内容得到 FTP 目录列表（可见 `user.txt`、`snap` 等）。
5. 把路径改为 `.ssh/id_rsa` 再请求一次，取回 `-----BEGIN OPENSSH PRIVATE KEY-----`，保存为 `id_rsa` 并 `chmod 600`。
6. `ssh -i id_rsa user@10.10.11.111` 登录，确认进入用户家目录（可见 `user.txt`）。

## PoC

```http
POST /upload HTTP/1.1
Host: forge.htb
Content-Type: application/x-www-form-urlencoded

url=http%3A%2F%2FaDmin.forGe.htb%2F&remote=1
```

```http
# 二级：通过内部 upload 接口用 ftp:// 读目录与私钥
url=http%3A%2F%2FaDmin.forGe.htb%2Fupload%3Fu%3Dftp%3A%2F%2Fuser%3Aheightofsecurity123%21%40FORGE.htb%2F&remote=1
url=http%3A%2F%2FaDmin.forGe.htb%2Fupload%3Fu%3Dftp%3A%2F%2Fuser%3Aheightofsecurity123%21%40FORGE.htb%2F.ssh%2Fid_rsa&remote=1
```

```bash
chmod 600 id_rsa
ssh -i id_rsa user@10.10.11.111
```

说明：上传接口把拉取结果当图片存到 `/uploads/<id>`，HTML/文本内容需从上传响应包或该地址直接查看；浏览器可能提示图片损坏。

## 变体与关联

- 与 [[web-generic-ssrf-scheme-filter-case-and-delimiter-variant-bypass]] 的对比：该卡是协议 scheme 的大小写/分隔符绕过（gopher 恢复任意 TCP）；本卡是主机名黑名单的大小写绕过，并串起内部 Vhost、泄露凭据与 ftp 文件读取，层次与目标不同。
- 与 [[upload-api-fileurl-ssrf-file-read]] 的对比：该卡直接用 `file://` 读本地文件；本卡需要先绕主机黑名单进入内部 Vhost，再借泄露的 FTP 凭据用 `ftp://` 读远端用户目录，触发条件与链路不同。
- 变体：主机黑名单还可用末尾点（`admin.forge.htb.`）、IDN/百分号编码、十进制 IP、DNS rebinding、302 跳转等绕过；无回显时改用 FTP/DNS 日志做盲 SSRF。
- 变体：`ftp://` 换成 `gopher://`/`dict://` 可进一步打内网 Redis 等；协议越多，黑名单越难穷举。
- 边界：后端只允许 http/https、按解析后的 IP 做内网黑名单、或主机黑名单在转小写后比较时，大小写变体失效。

## 检测与防御

- 修复：不要用字符串黑名单。先按解析器归一化 URL（scheme、host 转小写、去末尾点、解码），解析 DNS 后按目标 IP/网段做白名单，只允许业务必需协议（如仅 http/https），并限制重定向。
- 加固：内部 Vhost 不要只靠来源 IP 做唯一鉴权；敏感凭据不得出现在内部页面；FTP 不应与系统账号同口令，禁用明文 FTP，改用密钥与最小权限。
- 检测：上传/抓取接口的 URL 参数中出现混合大小写域名、非 http(s) 协议、内网主机名或 IP；服务端向 21 等非业务端口发起的连接；`/uploads` 中出现 HTML/文本内容而非图片。
- 关联：与 [[web-generic-ssrf-wget-shorthand-ftp-decimal-ip-secret-path-exfil]] 都用 ftp 作为 SSRF 的最后一跳，但该卡利用 wget 简写解析把秘密外带到攻击者 FTP 日志，本卡是利用目标自己的 ftp 服务与泄露凭据读取文件，互为不同入口。
