---
id: cloud-k8s-k0otkit-kube-proxy-daemonset-secret-injection-rootkit
title: k0otkit K8s rootkit：劫持 kube-proxy DaemonSet 注入特权容器 + Secret 分离载荷 + memfd 无文件执行，多节点反弹 shell
type: scenario
domain: cloud
path: cloud/k8s
technique: k0otkit-kube-proxy-daemonset-secret-injection-rootkit
aliases:
- k0otkit
- K8s rootkit
- kube-proxy DaemonSet 注入
- Secret 载荷分离
- memfd 无文件执行
- 多节点反弹 shell
tags:
- kubernetes
- rootkit
- daemonset
- kube-proxy
- secret
- memfd
- persistence
- fileless
- post-exploitation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:20:22+08:00'
  notes: '已对照原文核对：k0otkit.sh 中 secret proxy-cache/content、sed 定位 containers:/volumes: 行号、注入 cache volume(hostPath:/) 与 kube-proxy 镜像的 privileged 容器、env secretKeyRef、perl syscall(319) memfd 写 hex 载荷并从 /proc/$$$$/fd/ 执行、kubectl --kubeconfig /root/.kube/config replace、pre_exp.sh/handle_multi_reverse_shell.sh 均与卡片一致。原文未展示执行回显，confidence medium 合理；原文未给版本，未设 versions。dedup 与 Deployment/DaemonSet 持久化、kubeconfig 泄露等 related；dup-scan 无本卡 pair。'
---

## 一句话结论

拿到可修改 `kube-system` 的管理员 kubeconfig 后，k0otkit 不新建可疑工作负载，而是就地篡改 `kube-proxy` DaemonSet：把 Meterpreter 载荷放进 Secret，用 `sed` 向 DaemonSet 注入一个使用 kube-proxy 镜像的 `privileged` + `hostPath /` 容器，容器内经 perl 调用 `syscall(319)`（memfd_create）从 Secret 取载荷无文件执行；DaemonSet 会在所有节点持续重建该容器，从而批量反弹 root shell。

## 原理

- **借 DaemonSet 实现全节点持久化**：DaemonSet 保证每个节点（含 master，若容忍污点）运行一个 Pod。直接修改现成的 `kube-system/kube-proxy` DaemonSet，比新建 Deployment 更隐蔽，且控制器会持续修复副本、节点新增时自动扩散。
- **载荷与容器分离**：真实 Meterpreter 载荷存在 Secret（`proxy-cache`/`content`）里，注入的容器只通过 `env.valueFrom.secretKeyRef` 读取它；这样 DaemonSet 的 manifest 里看不到明文 payload，Secret 还可以单独更新以替换载荷。
- **就地取材**：注入容器复用 kube-proxy 自己的镜像与已有拉取策略，不引入新镜像；同时挂载 `hostPath: /`、开启 `privileged: true`，使载荷拥有节点 root 权限。
- **无文件执行**：容器 command 使用 perl 调 `syscall(319, ...)` 创建 memfd，把 Secret 中的十六进制载荷写入匿名内存文件，再通过 `/proc/$$$$/fd/<fd>` 执行；载荷不落磁盘，规避镜像层/文件扫描。
- **批量控制**：DaemonSet 滚动更新后每个节点都会起一个注入容器，`handle_multi_reverse_shell.sh` 负责同时接收多个节点反弹的 shell；后续改 Secret 即可更换载荷。
- **前提**：脚本依赖 `kubectl` 的 `--kubeconfig /root/.kube/config`（master 上的管理员凭据）；没有创建/修改 DaemonSet 与 Secret 的 RBAC 权限则无法执行。

## 触发条件

- 已获取集群管理员权限或等效 RBAC：能创建 Secret、能 patch/replace `kube-system` 下的 DaemonSet。
- 目标集群的 `kube-proxy` 以 DaemonSet 方式部署（kubectl 能读取其 manifest），且注入的 privileged/hostPath 未被准入策略禁止。
- 节点允许特权容器与 hostPath 挂载；有可用的反弹网络路径。
- 已生成 Meterpreter/k0otkit 载荷（`pre_exp.sh`），并准备好接收端。

## 利用步骤

1. 运行 `pre_exp.sh` 生成 k0otkit 脚本与载荷 Secret 数据；在攻击端准备多路监听（`handle_multi_reverse_shell.sh`）。
2. 将 `k0otkit.sh` 复制到 master，用管理员 kubeconfig 执行。
3. 脚本自动读取 `kube-system/kube-proxy` DaemonSet，定位 `containers:`/`volumes:` 行号与镜像名。
4. 创建 Secret（载荷内容），用 `sed` 在 DaemonSet 中追加 hostPath volume、privileged 容器与环境变量引用，`kubectl replace -f -` 提交。
5. 等待 DaemonSet 滚动更新，各节点启动注入容器；perl memfd 执行 Secret 载荷，反弹到监听端。
6. 在监听端接收多节点 shell；需要更换载荷时更新 Secret 并重启/滚动更新 DaemonSet。

## PoC

无独立漏洞 PoC（后渗透工具链卡）。原文最小操作序列：

```bash
# 生成 k0otkit 脚本与载荷
./pre_exp.sh
# 接收多节点反弹 shell
./handle_multi_reverse_shell.sh

# 在 master 上执行 k0otkit.sh，核心动作为：
# 1) kubectl -n kube-system get daemonsets kube-proxy -o yaml 取镜像与行号
# 2) 创建 Secret 保存 hex 载荷
# 3) sed 注入 hostPath: / 的 volume 和 privileged 容器，
#    容器 command 用 perl syscall(319) memfd_create 执行 Secret 载荷
# 4) kubectl -n kube-system replace -f -
```

注入容器的关键属性：`image` 复用 kube-proxy 镜像、`securityContext.privileged: true`、`volumeMounts` 挂载宿主 `/`、`env` 从 Secret 读取载荷。

## 变体与关联

- 通用 Deployment/DaemonSet 后门持久化见 [[cloud-k8s-workload-controller-backdoor-persistence-privileged-pod]]；CronJob 定时反弹见 [[cloud-k8s-cronjob-reverse-shell-persistence]]；Shadow API Server 持久化见 [[cloud-k8s-shadow-apiserver-anonymous-persistence]]。
- 特权/hostPath Pod 逃逸的基础机制见 [[cloud-container-k8s-workload-config-escape]]；节点失陷后收割 ServiceAccount token 见 [[cloud-k8s-node-sa-token-harvest-rbac-combination-takeover]]。
- 变体：把注入目标换成其他高权限 DaemonSet（网络插件、日志/监控 agent）同样可行；载荷也可换成普通 ELF，memfd 执行逻辑不变。

## 检测与防御

- **审计与准入**：对 `kube-system` DaemonSet 的修改、Secret 创建、privileged/hostPath 工作负载做审计告警；准入策略（PSA/OPA/Kyverno）禁止系统命名空间出现 privileged 容器与宿主根挂载。
- **检测**：比对 kube-proxy DaemonSet 的容器数量/镜像/command/env 是否偏离基线；监控 Secret 中的高熵二进制内容；节点侧检测 memfd 执行（`/proc/*/exe` 指向 `memfd:`、匿名可执行映射）与异常反弹连接。
- **权限**：严格控制谁能 patch DaemonSet/Secrets；master 上的 `/root/.kube/config` 加密与访问审计；定期轮换集群凭据。
- **响应**：发现 DaemonSet 被注入后回滚 manifest、删除 Secret、隔离节点并检查 kubelet/容器运行时日志。
- **说明**：原文只给出 k0otkit 的脚本与用法，未展示执行回显，本卡 confidence 标为 medium；脚本能力以公开项目 k0otkit 的机制为准。
