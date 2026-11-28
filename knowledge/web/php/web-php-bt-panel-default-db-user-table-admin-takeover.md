---
id: web-php-bt-panel-default-db-user-table-admin-takeover
title: 宝塔面板 default.db 离线篡改接管：导出 SQLite users 表，按 salt 插入管理员行后覆盖回服务器登录面板
type: scenario
domain: web
path: web/php
technique: bt-panel-default-db-user-table-tamper
aliases:
- 宝塔面板数据库改密
- default.db 覆盖
- bt 面板 users 表加管理员
- 宝塔面板接管
- panel/data/default.db
tags:
- baota
- bt-panel
- sqlite
- credential
- panel-takeover
- post-exploitation
- linux
- password-hash
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V831
  verified_at: '2026-11-15T21:20:04+08:00'
  notes: '已对照原文全文与24张图核对：图13/15/16 入口文件 port.pl/admin_path.pl/domain.conf/hhtps.pl/licenes.pl、图14 default.pl 不存在、图17 面板登录失败、图18 PwnKit 取得 root、图19 default.db 下载 SizeErr: 21 != 1765376、图20/21 目录打包 dir.zip 下载成功、图22 users 表、图23 新增 id=2/xxx 行（password+salt 字段）、图24 登录宝塔面板成功，均与卡片一致。原文未声明宝塔/系统版本，affected_versions 保持为空；原文未明示容器，已把''原文在容器内''修正为''原文取得 root 后''（staging 与 knowledge 同步）。dedup 与宝塔 phpMyAdmin 未授权卡为 related（入口与链不同），dup-scan 无涉及本篇 pair。未验证点：未本地复现；口令哈希算法依版本而定，卡内已注明需按实际算法生成。'
---

## 一句话结论

已获得服务器 root（容器内 root 亦可覆盖挂载的宿主目录时）后，若宝塔面板的明文/默认口令文件不存在或口令未知，可把面板 SQLite 库 `default.db` 复制出来，在 `users` 表按已有行的 salt 规则插入/修改一个管理员账号，再把 db 覆盖回原路径，直接用新账号登录面板完成接管；原文取得 root 后即用此法接管面板。

## 原理

- **面板账号存在 SQLite 里**：宝塔面板把管理员账号存放在 `default.db`（常见路径 `/www/server/panel/data/default.db`），`users` 表包含 `id/username/password/login_ip/login_time/phone/email/salt` 等字段；`password` 为按面板算法计算的加盐哈希，`salt` 每人独立。面板登录时只查这张表核对哈希，没有对数据库文件的完整性校验，因此有文件写权限即可伪造账号。
- **为什么需要 root**：`default.db` 属主与权限通常只允许 root/面板进程读写；低权 www 用户无法直接写回。原文先通过本地提权（CVE-2021-4034 等）拿到 root，再操作 db。
- **入口定位**：面板端口、安全入口与绑定域名分别记录在 `data/port.pl`、`data/admin_path.pl`、`data/domain.conf`；旧版本还可见 `hhtps.pl`、`licenes.pl` 等文件。原文按经验先找 `data/default.pl`（部分版本记录默认口令），该文件不存在时 `find . -name "*.pl"` 找到上述入口文件，确认面板地址后转向 db。
- **导出与覆盖**：直接经面板文件管理器/HTTP 下载 db 可能报大小校验错误（原文 `SizeErr: 21 != 1765376`）；改为在可访问目录新建目录并 `zip` 整个目录后下载，或用 shell 把 db 复制到 webroot 下载。修改完成后上传覆盖原 `default.db`，面板重新读取 users 表即认可新账号。
- **口令哈希**：不同宝塔版本 `password` 的加盐算法可能不同，需参照表中已有行的存储格式/对应该版本的登录代码生成（原文按现有 salt 在表里新增一行）；常见为「密码哈希 + salt」再哈希的形态，不能直接写明文。

## 触发条件

- 目标 Linux 已安装宝塔面板，且攻击者已获得 root/SYSTEM 或对 `/www/server/panel/data` 有读写权限（低权时需先提权）。
- 能读取面板入口信息（`port.pl`/`admin_path.pl`/`domain.conf`），面板服务可访问（含安全入口路径）。
- 能下载并在本地用 SQLite 工具打开 `default.db`，再把修改后的 db 覆盖回服务器。
- 面板未额外启用二次验证/双因素，或数据库改动不会被完整性检查拦截。

## 利用步骤

1. 定位面板目录与入口：`find /www/server/panel -name "*.pl"`，读取 `cat data/port.pl`、`cat data/admin_path.pl`、`cat data/domain.conf`（原文文件名含 `port.pl`、`admin_path.pl`、`hhtps.pl`、`licenes.pl`）。
2. 若 `data/default.pl` 存在且可读，先尝试其中的默认口令；不存在或登录失败则转向 db。
3. 复制 `data/default.db` 到 webroot 等可下载位置，或用 `zip` 打包面板数据目录后下载（原文用新建目录 + dir.zip 的方式绕过下载错误）。
4. 本地用 SQLite 工具打开 db，查看 `users` 表结构与已有行的 `password`/`salt` 存储格式。
5. 按相同算法生成自己的口令哈希，向 `users` 表插入一行（用户名、password、salt、必要字段），或直接更新现有管理员行的 password/salt。
6. 将修改后的 `default.db` 上传并覆盖原文件。
7. 访问 `https://<host>:<port><admin_path>`，用新账号登录面板；成功后可在面板内管理网站、数据库、计划任务等。

## PoC

```text
# 1) 定位宝塔面板入口（root shell）
find /www/server/panel -name "*.pl"
cat /www/server/panel/data/port.pl
cat /www/server/panel/data/admin_path.pl
cat /www/server/panel/data/domain.conf

# 2) 导出 default.db（可直接复制到 webroot，或打包后下载）
cp /www/server/panel/data/default.db /www/wwwroot/<site>/default.db
# 或
mkdir -p /www/wwwroot/<site>/dir && cp -r /www/server/panel/data/* /www/wwwroot/<site>/dir/ && zip -r /www/wwwroot/<site>/dir.zip /www/wwwroot/<site>/dir

# 3) 本地 SQLite 修改（表名/字段以实际 db 为准）
sqlite3 default.db
.tables
.schema users
INSERT INTO users (username, password, salt, login_ip, login_time, phone, email)
VALUES ('xxx', '<按面板算法生成的哈希>', '<salt>', '127.0.0.1', '<时间戳>', '', '');

# 4) 覆盖回服务器后登录面板
# https://<host>:<port><admin_path>  用户名 xxx + 自定义口令
```

原文成功标志：覆盖 db 后使用新增账号登录进入宝塔后台（首页/网站/FTP/数据库/监控/安全/文件/终端）。

## 变体与关联

- 变体：能读到 `data/default.pl` 时直接取默认/记录口令登录，无需改 db；部分版本口令在其它配置文件或面板日志中。
- 变体：仅有面板登录后的文件管理权限时，也可通过面板自带数据库/文件功能改 db，但需先进入面板，不属本链。
- 变体：同样思路适用于其它把账号存在本地 SQLite/配置文件且无完整性校验的管理面板。
- 关联：[[web-php-bt-panel-phpmyadmin-unauth-direct-login]]（同面板的 phpMyAdmin 未授权入口，另一个接管面）。
- 边界：db 文件路径随版本变化；面板启用 2FA、登录 IP 白名单或对 `default.db` 做完整性监控时，登录可能失败或触发告警。

## 检测与防御

- 检测：`/www/server/panel/data/default.db` 的 mtime/size/hash 异常变化；users 表新增未知账号或 password/salt 被改；面板目录被复制、打包（zip）或下载；面板登录来源 IP 突变。
- 防御：宝塔面板仅监听内网/VPN 并启用安全入口、强口令与二次验证；限制服务器上 web 用户对面板目录的访问；对面板数据目录做文件完整性监控；提权面（内核/pkexec）及时打补丁，避免攻击者取得 root 后改 db。
