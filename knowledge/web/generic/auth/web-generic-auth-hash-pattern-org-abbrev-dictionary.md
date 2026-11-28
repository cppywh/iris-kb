---
id: web-generic-auth-hash-pattern-org-abbrev-dictionary
title: 从数据库 hash 爆破结果归纳口令规律：组织英文简写+数字+特殊符位置拼出定向字典破后台
type: scenario
domain: web
path: web/generic/auth
technique: hash-pattern-derived-org-abbrev-dictionary
aliases:
- hash 爆破结果统计口令规律
- 公司英文简写+4位数字
- 特殊字符位置变体字典
- 针对性弱口令挖掘
- 复杂口令其实不强
tags:
- auth
- weak-password
- password-guessing
- dictionary
- hashtrack
- hashcat
- password-pattern
- credential-reuse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V793
  verified_at: '2026-11-15T01:51:36+08:00'
  notes: 已对照原文与图11-14核对：MySQL 用户表导出 hash、相同 hash 批量出现→8 位纯数字+小写字母掩码爆破得样本→归纳「4 位公司英文简写+4 位数字」规律→大小写与特殊符位置变体字典爆出后台口令 Abcd2333@ 并登入测试站后台，步骤与结论一致；hashcat 具体参数与 python 统计脚本为作者推广化改写，原文未给出，未实测
---

## 一句话结论

拿到数据库导出的口令 hash 后，先做一轮小字典/掩码爆破，把已命中的明文当作样本统计格式规律（例如「公司英文简写 4 位 + 4 位数字」），再按目标密码策略在简写大小写与特殊字符位置上组合扩展，就能用很小的定向字典破开管理后台那个看似满足复杂度要求的「强口令」。

## 原理

- 企业内口令不是随机的，通常围绕组织身份构造：公司英文简写、域名前缀、年份/工号 + 数字，再加一个特殊字符来满足复杂度策略；同一批员工的口令高度同构。
- 数据库里的口令列常是 MD5/SHA1 等快速哈希，且同一批初始化账号可能使用相同口令，表现为大量 hash 完全相同或规律分布，这是「默认口令/弱口令」的信号。
- 先用低成本的掩码爆破（如 8 位纯数字 + 小写字母）把一部分 hash 还原成明文，就得到了真实口令的格式样本；从样本可以归纳出缩写长度、数字位数、大小写与特殊字符位置。
- 密码复杂度策略只要求「包含特殊字符」，不限制位置；大多数人把特殊字符放在缩写与数字之间或末尾。因此变体空间远小于通用大字典：`<缩写>` + `#/@/!` + `<4位数字>`、`<缩写>` + `<4位数字>` + `<特殊符>`、简写首字母大写 + 数字等几十到几百个候选就能覆盖。
- 之所以危险：这种口令能通过复杂度检查，常规弱口令 TOP 字典反而不含它；但对了解组织的人而言是「语义口令」，一旦掌握一条样本规律，命中率远高于盲爆。

## 触发条件

- 能拿到目标数据库的口令 hash（数据库暴露公网、弱口令进库、SQL 注入拖库、配置文件泄露等）。
- hash 可破解：无盐或 salt 可获取、使用快速哈希（MD5/SHA1/SHA256 等），非 bcrypt/argon2 等慢哈希。
- 已爆破出部分样本，且样本呈现组织相关格式（缩写、域名、年份、数字段）。
- 目标后台登录接口无强验证码/失败锁定，或可低频、分布式尝试。
- 测试环境与生产环境共用账号体系或口令习惯（常见于同一厂商/同一批运维）。

## 利用步骤

1. 导出目标用户表全部 `username`、`password`、`salt` 字段，按 hash 值分组统计，先找 hash 完全相同的账号（弱口令/默认口令优先）。
2. 用 hashcat/john 做低阶掩码爆破：8 位纯数字+小写字母、常见年份后缀等，拿到第一批明文。
3. 统计样本规律：提取固定前缀（组织英文简写/域名/产品名）、数字长度与范围、大小写模式、特殊字符及其位置；记录满足登录策略所需的最小改动。
4. 生成定向字典：简写原样/首字母大写/全大写分别与数字、特殊字符按常见位置组合（缩写+特殊符+数字、缩写+数字+特殊符、缩写+数字+额外数字）。
5. 先在同一数据库的其他账号或测试站后台低频验证字典命中率，再对生产后台管理员账号做小批量尝试，观察锁定与验证码。
6. 命中后只做只读验证（当前用户、菜单、数据量），把该口令加入线索池，按语义变体尝试其他系统（见关联卡）。

## PoC

```bash
# 1) 先跑 8 位纯数字+小写字母的掩码，拿到第一批样本
hashcat -m 0 hashes.txt -a 3 '?l?l?l?l?d?d?d?d' --potfile-path pattern.pot
hashcat -m 0 hashes.txt --show --potfile-path pattern.pot

# 2) 统计命中明文的公共前缀/数字段/特殊字符位置（示意）
python - <<'PY'
import collections, re
lines = [l.split(':', 1)[1].strip() for l in open('pattern.pot', encoding='utf-8') if ':' in l]
for p in lines:
    m = re.match(r'^([A-Za-z]{2,8})([#@!.]?)(\d{2,6})([#@!.]?)$', p)
    print(p, '->', m.groups() if m else 'no-match')
PY
```

```python
# 3) 按规律生成定向字典（示意，缩写与数字段按实测样本替换）
org = ["org", "Org", "ORG"]
seps = ["", "#", "@", "!", "."]
digits = ["2022", "2023", "2333", "1234"]
words = {o + s + d for o in org for s in seps for d in digits}
words |= {o + d + s for o in org for s in seps if s for d in digits}
open("targeted.txt", "w", encoding="utf-8").write("\n".join(sorted(words)))
```

```text
# 4) 对后台登录做低频尝试（Burp Intruder/ffuf 等），控制速率并观察锁定/验证码
POST /admin/login HTTP/1.1
username=admin&password=<candidate from targeted.txt>
```

## 变体与关联

- 关联：纯 OSINT 场景下的组织缩写字典（不依赖 hash 样本），见 [[web-generic-auth-org-abbreviation-default-password-guess]]；本卡多出「hash 爆破取样 → 归纳规律 → 复杂度策略变体」这一段，触发条件与字典构造方法不同。
- 关联：已有一个明文口令后做语义变体跨服务碰撞，见 [[pentest-initial-access-password-semantic-mutation-reuse]]；从数据库口令表导出一批候选口令横向喷洒，见 [[pentest-lateral-movement-db-password-table-wordlist-mssql]]。
- 变体：若数据来自测试环境，则命中后台后继续核对与生产共用的账号口令，直接复用到生产登录（测试环境软肋见 [[pentest-recon-third-party-test-system-body-fingerprint-search]]）。
- 边界：目标使用 bcrypt/argon2 加盐慢哈希且口令长度足够时，爆破成本陡增；登录启用 MFA、失败锁定或强验证码时，定向字典也难以落地。

## 检测与防御

- 防御：口令存储使用 bcrypt/argon2 等慢哈希并逐用户加盐；管理员口令随机生成并纳入密码管理器，禁止用组织名/域名/年份构造；启用 MFA、失败锁定与验证码。
- 加固：数据库禁止公网暴露与弱口令登录；测试环境使用独立账号体系，不与生产共用口令；对同一来源的登录失败与成功后紧跟成功的模式告警。
- 检测：数据库中成批相同的口令 hash 是弱口令信号，应主动审计并强制改密；SIEM 侧关注「先大量 hash 破解特征流量、后后台低频登录尝试」的组合。
- 响应：发现口令规律泄露后，轮换同一批次所有账号口令（不只改被命中的单个账号），并检查其他系统是否复用。
