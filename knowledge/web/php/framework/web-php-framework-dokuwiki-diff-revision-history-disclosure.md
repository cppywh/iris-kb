---
id: web-php-framework-dokuwiki-diff-revision-history-disclosure
title: DokuWiki 禁用 recent/revisions 后 ?do=diff 仍泄露旧版本内容：从修订下拉找回已删除的 flag
type: scenario
domain: web
path: web/php/framework
technique: dokuwiki-diff-revision-history-disclosure
aliases:
- DokuWiki 历史版本泄露
- do=diff 读取旧内容
- DokuWiki revisions 绕过
- 已删除 flag 恢复
- DokuWiki 修订差异泄露
tags:
- php
- dokuwiki
- information-disclosure
- revision-history
- diff
- cms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V799
  verified_at: '2026-11-15T05:01:33+08:00'
  notes: '已对照原文与36图核对：图16 do=recent 显示 Action disabled: recent；图17 ?do=diff 的修订下拉列出 2022/10/08 10:20 created、10:21 flag?、10:21 Oh no remove flag、2022/10/21 02:53 external edit；图18 选中删除前版本后 diff 以 -flag{d1gandFInD_d0kuw1k1_unexpectEd_API} 显示被删内容，与卡内 flag 完全一致。DokuWiki 2022-07-31a 仅为原文测试版本，原文无受影响区间，未设 affected_versions。未验证点：未在其他 DokuWiki 版本复现。'
---

## 一句话结论

DokuWiki 管理员删除页面上的敏感内容（如 flag）、并关闭「最近更改（recent changes）」与「历史记录（revisions）」后，旧版本内容仍保存在修订数据中：直接访问 `doku.php?id=<页面>&do=diff`，从「Differences」页的修订下拉框选择删除前的版本，diff 里会以 `-flag{...}` 形式显示已被删除的原文。

## 原理

- **DokuWiki 的修订存储**：每次编辑会把旧版本保存为 revision（默认存放在 `data/attic/`），并在 changelog 中记录时间、修改者与摘要。`do=diff` 页面读取 changelog 列出可比较的修订版本，再用 diff 引擎渲染两个版本之间的差异。
- **关闭的是入口不是数据**：禁用 recent changes 只是让 `do=recent` 不可用，禁用 revisions 功能也可能只影响 `do=revisions` 页面或后续保留数量；`do=diff` 仍然是独立 action，且历史修订数据仍在，因此删除前的页面内容可以通过 diff 找回。
- **利用点**：diff 页面的修订下拉框会列出所有可比较版本（截图中可见 `2022/10/08 10:20 created`、`2022/10/08 10:21 flag?`、`2022/10/08 10:21 Oh no remove flag`、`2022/10/21 02:53 external edit`）；选中删除 flag 前的版本与当前版本比较，diff 左侧以红色 `-flag{d1gandFInD_d0kuw1k1_unexpectEd_API}` 显示被删内容。
- **为什么容易忽略**：管理员认为「历史记录功能关了」= 历史不可见，但 diff 属于页面阅读/比较功能，默认对所有可读页面开放；只有清空 attic 修订文件或禁用 diff action/收紧 ACL 才真正阻断。
- **类似面**：`do=revisions` 若仍可用会直接列出旧版本链接；`rev=` 参数（若被允许）可直接渲染旧版本页面；导出/备份中也可能保留历史。

## 触发条件

- 目标为 DokuWiki（原文测试版本 2022-07-31a "Igor"），页面曾包含敏感内容并被删除或覆盖。
- 旧修订仍保存在 `data/attic`/changelog 中（未手动清理，revisions 保留数不为 0，或关闭功能未触发清理）。
- `do=diff` action 未被禁用，且攻击者对页面有读权限（DokuWiki ACL）。
- 页面名称/ID 可知（如首页 `start`）。

## 利用步骤

1. 访问目标 wiki 首页或已知页面：`/doku.php?id=start`。
2. 直接请求 diff：`/doku.php?id=start&do=diff`，观察是否出现「Differences」页面与修订下拉框。
3. 在左侧/右侧修订下拉框中枚举历史时间点，尤其是删除敏感内容前的一次编辑（摘要常含 remove/delete/flag 等提示）。
4. 选择旧版本与当前版本比较，从 diff 的 `-` 行读取被删除的原文（flag、口令、内部地址等）。
5. 若 `do=revisions` 可用，也可从修订列表直接打开旧版本；若页面被重命名/删除，检查 attic 与 changelog 中的历史页面名。

## PoC

```http
GET /doku.php?id=start&do=diff HTTP/1.1
Host: target
```

响应「Differences」页包含修订下拉：

```text
2022/10/08 10:20 created
2022/10/08 10:21 flag?
2022/10/08 10:21 Oh no remove flag
2022/10/21 02:53 external edit
```

选择 `2022/10/08 10:21 flag?` 与当前版本比较，diff 显示：

```diff
 Everyone loves FLAG, isn't it?
-flag{d1gandFInD_d0kuw1k1_unexpectEd_API}
```

原文截图确认通过该 diff 页面恢复出被删除的 flag；未在其它版本复现。

## 变体与关联

- 变体：`do=revisions` 未禁用时直接列出旧版本；`rev=<timestamp>` 参数在部分配置下可渲染旧版本页面。
- 变体：页面被删除后，changelog/attic 中仍可能保留内容，可尝试 `do=diff` 指定已删除页面名或查看 `do=recent` 的历史记录（若未清理）。
- 关联：[[web-generic-client-side-score-trust]] 等客户端信任类信息泄露不同；本条是服务端修订存储的访问控制缺口。
- 边界：管理员将 `revisions` 设为 0 并在保存时清理 attic、手动删除 `data/attic`、禁用 diff action 或收紧 ACL 后失效；原文未给出该行为的受影响版本区间，2022-07-31a 仅为测试版本。

## 检测与防御

- 检测：访问日志中出现对敏感页面的 `do=diff`、`do=revisions`、`rev=` 请求，尤其在同一 IP 上枚举多个修订时间点；diff 响应中出现已删除的敏感字符串。
- 防御：不要把敏感信息粘贴到 wiki；删除内容后同时清理旧修订（降低 `revisions` 保留数并触发清理、手动删除 `data/attic` 对应文件、重建页面）。
- 防御：通过 ACL/插件禁用不需要的 `diff`/`revisions` action；对敏感页面限制读权限；升级 DokuWiki 并关注官方对历史泄露的处理建议。
- 加固：定期审计 attic 与 changelog 中的敏感内容；备份导出同样纳入清理范围。
