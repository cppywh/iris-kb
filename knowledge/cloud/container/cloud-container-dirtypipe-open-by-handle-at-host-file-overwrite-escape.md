---
id: cloud-container-dirtypipe-open-by-handle-at-host-file-overwrite-escape
title: 容器持有 CAP_DAC_READ_SEARCH：open_by_handle_at 取宿主文件 fd 后借 Dirty Pipe 覆写宿主文件页缓存逃逸
type: scenario
domain: cloud
path: cloud/container
technique: dirtypipe-open-by-handle-at-host-file-pagecache-overwrite
aliases:
- Dirty Pipe 容器逃逸
- CVE-2022-0847 覆盖宿主文件
- open_by_handle_at 写宿主文件
- dp 工具
- 容器逃逸写宿主文件
tags:
- cloud
- container
- docker
- escape
- capability
- dirtypipe
- cve-2022-0847
- page-cache
cve:
- CVE-2022-0847
severity: critical
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V784
  verified_at: '2026-11-14T20:41:07+08:00'
  notes: 已对照原文与图13核对：容器内 /dp /home/happi0/flag dump 后以 "1" "hacked~~~~" 覆写，宿主 cat 显示 hacked~~~~z!!!!；CAP_DAC_READ_SEARCH+open_by_handle_at 取只读 fd 再用 Dirty Pipe 合并写篡改宿主文件的组合与原文一致。原文未显式标注受影响版本（linux-5.11.1 仅调试环境），未设 affected_versions；页缓存写不落盘/首字节不可写为通用背景；未复现 PoC。
---

## 一句话结论

容器若持有 `CAP_DAC_READ_SEARCH`，可在容器内通过 `open_by_handle_at(2)` 按文件句柄打开宿主机文件、拿到只读 fd，再用 Dirty Pipe（CVE-2022-0847）的 `splice()` + `write()` 把数据合并写进该文件的页缓存，绕过只读与写权限检查，从容器内篡改宿主机文件（原文实测改写宿主 `/home/happi0/flag`）；换成宿主 `/etc/passwd` 等文件即可进一步做提权/持久化，完成容器到宿主机的逃逸（写方向）。

## 原理

- **CAP_DAC_READ_SEARCH 与 open_by_handle_at**：该 capability 允许进程绕过文件读权限与目录搜索（traverse）检查；配合 `name_to_handle_at` 取得的文件系统句柄，`open_by_handle_at` 可以不经路径解析直接打开同一文件系统上的文件。容器与宿主机共享内核和文件系统，容器内可从宿主 bind mount 进来的文件（如 `/etc/hosts`）取得宿主文件系统句柄，进而打开宿主机文件——这是 shocker 类逃逸的经典读原语，但常规只能得到只读 fd，且该 capability 本身不带写权限。
- **Dirty Pipe 补齐「写」**：CVE-2022-0847 中 `copy_page_to_iter_pipe()` / `push_pipe()` 在 `splice()` 把文件页挂到管道时没有初始化 `pipe_buffer.flags`；若该 buffer 残留 `PIPE_BUF_FLAG_CAN_MERGE`（0x10），后续 `write()` 会走「合并写」分支，把数据写进 `buf->page` 指向的页缓存页。`write()` 只检查管道，不检查底层文件/挂载的写权限，因此即使 fd 是 `O_RDONLY`、目标是只读文件或只读挂载也能写入。
- **两步组合**：`open_by_handle_at` 解决「拿到宿主文件的 fd」（绕过 mount namespace 的路径隔离），Dirty Pipe 解决「用只读 fd 写」，正好补上 shocker 只能读的缺口，把容器逃逸从读取升级为篡改。
- **为什么影响宿主机**：写入落在页缓存，宿主机上所有打开该文件的进程都能读到修改后的内容；但写入不改变磁盘内容，页被回收后重新从磁盘读取会恢复原文件，因此属于「运行期篡改」。

## 触发条件

- 容器持有 `CAP_DAC_READ_SEARCH`（`docker run --cap-add=CAP_DAC_READ_SEARCH`，或 K8s `securityContext.capabilities.add`）。
- 宿主机内核存在 CVE-2022-0847（Dirty Pipe）。
- 容器内可执行利用程序（可编译或静态投放 `/dp` 工具）。
- 目标宿主文件与容器内可见的 bind mount 文件属于同一文件系统（用于取得文件句柄）。原文演示用 greenhandatsjtu/CVE-2022-0847-Container-Escape 的 `/dp` 工具。
- 仅限授权测试。

## 利用步骤

1. 确认能力：容器内 `cat /proc/self/status | grep CapEff`、`getpcaps <pid>`，确认 `CAP_DAC_READ_SEARCH`。
2. 准备 PoC：把 `/dp` 工具编译后投放到容器内并 `chmod +x`。
3. 先 dump 验证句柄访问：`/dp /home/happi0/flag`，能读出宿主文件内容说明已拿到宿主文件的只读 fd。
4. 覆写宿主文件：`/dp /home/happi0/flag "1" "hacked~~~~"`；回到宿主机 `cat` 该文件可见被改写（首字节因 Dirty Pipe 限制保持不变，尾部残留原内容）。
5. 按同样方式替换目标为宿主 `/etc/passwd` 中 root 的密码字段等「长度不变、只覆盖已有区间」的内容，或 su/sshd 等宿主进程会读取的配置文件，完成提权或持久化。
6. 清理：POC 先 dump 原内容、便于还原；测试后恢复受影响文件并移除容器。

## PoC

```text
root@22341da609ef:/# /dp /home/happi0/flag
Dumping /home/happi0/flag successfully, content:
hack me plz!!!!
root@22341da609ef:/# /dp /home/happi0/flag "1" "hacked~~~~"
Overwrite /home/happi0/flag successfully.

# 宿主机侧复查
$ cat flag
hacked~~~~z!!!!
```

首字节未被修改、尾部 `z!!!!` 为原文件残留，符合 Dirty Pipe「第一个字节不可写」的约束；原文图 13 即为该过程的容器内/宿主机双端实拍。

## 变体与关联

- 同原语不同终点：[[cloud-container-cap-dac-read-search-shocker-open-by-handle-host-file-read]] 用 `open_by_handle_at` 只读宿主文件（shocker 读 `/etc/shadow`）；本卡叠加 Dirty Pipe 走通写路径，实现篡改而非读取。
- 同一内核漏洞的宿主机视角：[[pentest-privilege-escalation-dirtypipe-cve-2022-0847-msf-root]]（本地提权 root）。
- 变体：若目标文件本身已在容器内以只读 bind mount 可见，则无需 `open_by_handle_at`，可直接用 Dirty Pipe 覆写（参见 [[cloud-container-dirtypipe-runc-readonly-mount-binary-overwrite-escape]]）；容器若对宿主路径本就有写权限，则不需要本链。
- 边界：seccomp/AppArmor 可拦截 `open_by_handle_at`；Dirty Pipe 单次写不能跨页、不能改变文件大小、首字节不可写；页缓存写入不落盘，页回收/重启后文件恢复原样。

## 检测与防御

- **防御**：不向容器授予 `CAP_DAC_READ_SEARCH`；升级内核修复 CVE-2022-0847；用 seccomp/AppArmor 限制 `open_by_handle_at` / `name_to_handle_at`；避免把宿主机文件 bind mount 进不可信容器；K8s 用 PodSecurity 限制 capabilities。
- **检测**：容器内出现 `getpcaps`/CapEff 探测、shocker/`dp` 类二进制；auditd 审计 `open_by_handle_at`（如 `-a always -S open_by_handle_at`）；容器进程先从只读 fd `splice()` 再向同一管道 `write()` 的异常 syscall 组合；宿主文件读取内容与磁盘镜像/包管理器校验和不一致（页缓存被改而磁盘未变）。
