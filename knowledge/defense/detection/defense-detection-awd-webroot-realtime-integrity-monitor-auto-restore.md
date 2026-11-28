---
id: defense-detection-awd-webroot-realtime-integrity-monitor-auto-restore
title: AWD 网站目录实时完整性监控与自动还原：MD5 基线轮询 + 新增文件隔离 + 被改文件从备份回滚
type: scenario
domain: defense
path: defense/detection
technique: realtime-file-integrity-monitor-quarantine-restore
aliases:
- AWD 文件监控脚本
- 网站目录防篡改监控
- MD5 基线实时监控
- 新增文件隔离
- 被改文件自动还原
- 免死金牌标记
tags:
- file-integrity-monitoring
- fim
- md5
- webshell
- awd
- detection
- quarantine
- auto-restore
- python
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V706
  verified_at: '2026-11-13T22:20:40+08:00'
  notes: 已对照原文（无图）核对：MD5 基线+备份、新增文件隔离、被改文件先移差异目录再回滚、drops_log 放行标记、2 秒轮询均与原文 python2 脚本一致；卡内 PoC 为标注过的 Python3 最小重写，已知缺陷(basename 重名覆盖/f.read 一次性读取/异常 break/静态标记)与原文脚本一致；与离线 diff 取证卡不同链；未运行脚本
---

## 一句话结论

在网站根目录部署一个常驻 Python 监控脚本：启动时对所有业务文件做 MD5 基线并复制一份备份，之后每隔数秒重新遍历目录，新增文件读内容后移入隔离目录、基线内文件哈希变化则先隔离再从未篡改备份回滚，可在秒级发现并压制 AWD 中被对手投放的 webshell 与对现有页面的篡改，同时保留样本与日志供复盘。

## 原理

- **基线 + 周期比对**：文件完整性监控（FIM）的核心是「已知良好状态」与「当前状态」的差集。启动时记录 `路径 → MD5` 字典并备份全部文件；轮询时对当前文件列表与基线列表做集合对称差得到新增/删除，对基线文件重新计算 MD5 得到被修改文件。
- **新增文件即隔离**：Web 层后门（一句话、大马、不死马落地文件）和上传马在基线上必然表现为「新增文件」。脚本读取新增文件内容，若不含预设的放行标记就把文件移入隔离目录而不是直接删除——保留证据、避免误删业务临时文件，同时让后门立即不可访问。
- **被改文件回滚**：对 MD5 变化的基线文件，同样先移入差异目录，再从备份目录把原文件拷回，站点功能在秒级恢复；攻击者插入的 `eval`/`include` 行随原文件一起被替换掉。
- **放行标记（免死金牌）**：脚本自身运行产生的日志/隔离目录文件名含固定特殊字符串，且内容检查时凡包含放行标记字符串的文件不处理，避免监控把自身写出的文件当成 webshell 反复隔离。
- **为什么有效**：轮询间隔远小于 AWD 中「种马—利用—拿 flag」的窗口；即使对手写入变形马、加密马，FIM 也不依赖特征库，只看「文件是否新增/被改」这一行为事实。

## 触发条件

- 可在一台 Linux 主机上常驻运行 Python 脚本，且对网站根目录有读写权限（AWD 靶机、托管服务器均常见）。
- 启动时网站处于干净状态（基线可信），并有独立于网站目录的备份/隔离目录。
- 站点文件量可控（万级以内轮询开销可接受）；监控进程不会被对手轻易 kill（可用独立用户、`nohup`/systemd 守护）。
- 业务允许「新增文件立即隔离」的策略，或需先把上传目录、缓存/日志目录加入白名单。

## 利用步骤

1. 确认网站根目录处于干净状态，选定备份目录与隔离目录（放在 Web 根之外，或以特殊前缀命名并加入排除规则）。
2. 启动脚本：递归记录所有业务文件的 MD5，并逐个复制到备份目录；把监控自身目录名作为排除字符串。
3. 进入轮询循环（例如 2 秒）：比较文件列表差集、重算基线文件 MD5。
4. 对新增文件：读取内容，含放行标记则跳过，否则移动到隔离目录并记录日志（时间、原路径）。
5. 对被改文件：读取内容，含放行标记则跳过，否则移动到差异目录，再从备份恢复原文件并记录日志。
6. 处置告警：人工复核隔离目录中的样本、访问日志与进程，定位投放入口；确认无误后清理并修补漏洞。

## PoC

最小 Python 3 实现（生产使用需加异常处理、目录白名单与大文件分块哈希）：

```python
import hashlib, os, shutil, time

ROOT = "/var/www/html"
BAK, QUAR = "/opt/fim/bak", "/opt/fim/quarantine"
MARK = "fim-allow-2026"          # 放行标记，需写入监控自身产生的文件
EXCLUDE = "/opt/fim"             # 监控自身目录不参与监控

def files():
    out = []
    for d, _, fs in os.walk(ROOT):
        if EXCLUDE in d:
            continue
        out += [os.path.join(d, f) for f in fs]
    return out

def md5(p):
    h = hashlib.md5()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def safe(p):
    try:
        return MARK.encode() in open(p, "rb").read()
    except OSError:
        return True              # 读不了先放过，交给人工

os.makedirs(BAK, exist_ok=True); os.makedirs(QUAR, exist_ok=True)
base = {p: md5(p) for p in files()}
for p in base:
    shutil.copy2(p, os.path.join(BAK, hashlib.md5(p.encode()).hexdigest()))

while True:
    cur = set(files())
    for p in cur - set(base):                       # 新增文件
        if not safe(p):
            shutil.move(p, os.path.join(QUAR, hashlib.md5(p.encode()).hexdigest()))
    for p in list(base):                            # 基线文件被改
        if p in cur and md5(p) != base[p] and not safe(p):
            shutil.move(p, os.path.join(QUAR, hashlib.md5(p.encode()).hexdigest()))
            shutil.copy2(os.path.join(BAK, hashlib.md5(p.encode()).hexdigest()), p)
    time.sleep(2)
```

## 变体与关联

- 事件驱动替代轮询：`inotifywait -m -r` 或 `pyinotify` 监听 `create/modify/moved_to`，延迟更低但需处理事件风暴与目录新增。
- 成熟方案：AIDE/Tripwire（基线数据库 + 定时校验）、`git` 工作区（`git status` 即差异）、OSSEC/Wazuh FIM 模块；AWD 场景更看重「秒级 + 自动隔离」。
- 与 [[defense-incident-response-source-diff-md5-webshell-hunt]] 的区别：该卡是入侵后的离线取证方法（拿当前目录与干净备份 diff，人工定位新增行）；本卡是运行期的自动监控与自动响应（隔离 + 回滚），触发条件、部署方式与处置动作不同，共享的只是 MD5 基线这一原语。
- 对抗与绕过：知道脚本细节的对手可在 webshell 内容中加入放行标记绕过内容检查，或直接 kill 监控进程、把马写到监控排除目录/未监控路径；因此脚本必须配合进程守护、目录白名单最小化和日志外送。

## 检测与防御

- 监控自身可信：脚本与基线备份放在 Web 根之外，以非 Web 用户运行并设只读权限；用 systemd/nohup 守护并监控进程存活。
- 减少误报：上传目录、缓存、session、日志等高频变化目录按业务白名单处理（例如只告警不隔离）；对二进制文件分块哈希。
- 证据保留：隔离目录保存原始文件而非删除，记录原路径、时间与哈希；与访问日志时间线关联定位入口。
- 已知缺陷（原脚本形态）：备份与隔离使用 `basename` 会在不同子目录同名文件时互相覆盖；一次性 `read()` 读大文件可能失败；单文件读取异常若 `break` 会中断整轮检查；静态放行标记可被对手利用。部署时应按完整路径哈希命名、分块读取并继续处理后续文件。
