---
id: cloud-k8s-mysql-exposure-three-paths
title: K8s 环境下 MySQL 的三条到达路径：NodePort 直连、Pod 环境变量发现与节点 docker inspect 凭据读取
type: scenario
domain: cloud
path: cloud/k8s
technique: k8s-mysql-exposure-credential-discovery
aliases:
- K8s MySQL 攻击路径
- NodePort MySQL 弱口令
- Pod 环境变量找数据库
- docker inspect MySQL 密码
- 云原生数据库暴露面
tags:
- kubernetes
- mysql
- nodeport
- weak-password
- environment-variable
- docker-inspect
- credential-discovery
- lateral-movement
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V810
  verified_at: '2026-11-15T09:40:02+08:00'
  notes: 已对照原文全文与 5 张图核对：MySQL 三条路径（NodePort 直连弱口令、Pod 环境变量发现内网地址、逃逸节点后 docker inspect 容器环境变量）与图 2 的攻击路径 2-1/2-2/3-1/3-2/3-3 及正文攻击点 5 一致；同节点前提与环境变量是否含密码的限定见边界。PoC 命令为按原文归纳的最小示例，已加注说明。原文无受影响版本区间。dedup 候选 mysql-loadfile SA token 为获得 MySQL 后的下一步、Gitea docker inspect 为同类原语不同场景，非同一链；dup-scan 无本篇 pair。
---

## 一句话结论

Kubernetes 集群里的 MySQL 有三条典型到达路径：① 通过 NodePort（30000–32767）把 MySQL 端口映射到节点外网，直接弱口令登录；② 先拿下业务 Pod 的 shell，从环境变量/配置文件发现 MySQL Service 内网地址，在 Pod 内弱口令连接；③ 拿下 Pod 后逃逸到节点，用 `docker inspect`（或 `docker exec`）读取同节点 MySQL 容器的环境变量，直接拿到数据库名、root 密码和连接地址。三条路径的共同前提是数据库弱口令或凭据以环境变量形式暴露。

## 原理

- **NodePort 暴露**：K8s 的 `Service` 类型 `NodePort` 会把服务端口映射到每个节点的 30000–32767 区间；管理员为图方便把 MySQL 以 NodePort 方式对外（或误把数据库 Service 设成 NodePort），数据库端口就从集群内网暴露到节点外网，攻击者可直接连库爆破/弱口令登录。文章的实际案例是某节点通过 NodePort 映射了 MySQL 端口，弱口令即可登录。
- **Pod 环境变量发现**：业务容器通常通过 `env`/`envFrom` 注入数据库连接信息（`MYSQL_HOST`、`MYSQL_PORT`、`DB_PASSWORD` 等），或写在应用配置文件里。拿到 Pod shell 后读取环境变量、`/proc/1/environ`、应用配置，即可得到 MySQL Service 的内网地址（如 `mysql-service.default.svc.cluster.local`），在 Pod 内直接连接数据库；若口令弱，同样可登录。
- **节点 docker inspect**：容器本质是节点上的进程。逃逸到节点（特权容器、docker.sock、hostPath 等，见关联卡）后，`docker ps` 能看到同节点运行的 MySQL 容器；`docker inspect` 的 `.Config.Env` 保存了容器启动时的环境变量（`MYSQL_ROOT_PASSWORD`、`MYSQL_DATABASE` 等），或直接 `docker exec` 进入容器读取。文章前置条件：MySQL 容器与业务容器部署在同一节点；环境中是否保存密码取决于 MySQL 容器的具体配置。
- **为什么这三条路常同时成立**：数据库连接凭据必须被业务容器获取，云原生部署习惯把它放进环境变量或 ConfigMap/Secret；NodePort 又提供了绕过网络隔离的入口；节点上的容器运行时元数据对 root 完全可见。三者叠加使“从外部或 Pod 内到达 MySQL”成为常见横向步骤。

## 触发条件

- 集群中存在以 NodePort（或 LoadBalancer）对外暴露的 MySQL Service，且数据库允许远程登录。
- 或攻击者已取得业务 Pod 的 shell（Web RCE、Log4j2/Spring 等入口），Pod 环境变量/配置文件中含 MySQL 地址或凭据。
- 或攻击者已从 Pod 逃逸到节点且具备 root 权限，MySQL 容器与业务容器同节点（路径三）。
- 数据库使用弱口令，或凭据已从环境变量/配置中泄露；目标未通过网络策略限制数据库访问。

## 利用步骤

1. **外部扫描**：对目标节点扫描 30000–32767 端口，识别 MySQL 指纹；`mysql -h <node-ip> -P <nodeport> -u root -p` 尝试弱口令（root/空密码、root/root、root/123456 等）。
2. **Pod 内发现**：拿到 shell 后执行 `env | grep -i -E 'mysql|db|database'`、`cat /proc/1/environ | tr '\0' '\n'`、检查应用配置文件（如 `config.php`、`application.yml`），得到 MySQL 地址与账号；在 Pod 内用 `mysql -h <service> -u <user> -p` 连接。
3. **节点侧读取**：逃逸到节点后 `docker ps | grep -i mysql` 定位容器，`docker inspect <container> --format '{{json .Config.Env}}'` 读取 `MYSQL_ROOT_PASSWORD` 等变量；或 `docker exec -it <container> env`、`docker exec -it <container> mysql -uroot -p<密码>`。
4. **验证与扩展**：登录成功后读取业务库、`load_file` 读 Pod 内 ServiceAccount Token（见关联卡）或进一步横向。

## PoC

以下命令为按原文三条路径归纳的最小示例（原文未附具体命令）：

```bash
# 路径一：NodePort 暴露的 MySQL 直连
nmap -Pn -p 30000-32767 <node-ip>
mysql -h <node-ip> -P <nodeport> -u root -p

# 路径二：Pod 内读取环境变量与配置，发现内网 MySQL 地址
env | grep -i -E 'mysql|db|database'
cat /proc/1/environ | tr '\0' '\n' | grep -i mysql
mysql -h mysql-service.default.svc.cluster.local -u root -p

# 路径三：节点上从 MySQL 容器环境变量读取凭据
docker ps | grep -i mysql
docker inspect <container-id> --format '{{json .Config.Env}}'
docker exec -it <container-id> env | grep -i mysql
```

```text
# 典型环境变量（具体名称取决于镜像/部署配置）
MYSQL_ROOT_PASSWORD=...
MYSQL_DATABASE=...
MYSQL_HOST=mysql-service
MYSQL_PORT=3306
```

## 变体与关联

- 关联：[[cloud-k8s-mysql-loadfile-sa-token-kubectl-hostpath-escape]] 是拿到 MySQL root 后的下一步——`load_file` 读 Pod 内 SA token 并接管集群；本卡解决“如何到达 MySQL”。
- 关联：[[pentest-lateral-movement-docker-inspect-env-gitea-db-password-admin-reuse]] 是 `docker inspect` 环境变量取数据库口令的同类手法（Gitea 场景），本卡把它放进 K8s 三条路径的框架。
- 关联：[[cloud-container-docker-privileged-host-disk-escape]]、[[cloud-container-docker-socket-tcp-escape]]、[[cloud-container-host-dir-bind-mount-etc-crontab-escape]] 等提供路径三所需的节点逃逸原语；[[cloud-k8s-k8s-kubelet-unauth]] 等组件未授权可作为进入 Pod/节点的替代入口。
- 边界：NodePort 路径要求 MySQL 允许远程连接且防火墙放通节点端口；路径二依赖应用把地址/凭据放进环境变量或可读配置；路径三要求已逃逸到节点且 MySQL 容器同节点，环境变量中是否保存密码取决于镜像配置（部分部署使用 Secret 挂载文件而非 env）。

## 检测与防御

- 防御：数据库不要使用 NodePort/LoadBalancer 暴露，改用 ClusterIP + 应用内访问；用 NetworkPolicy 限制只有业务 Pod 能访问数据库；数据库强口令并定期轮换。
- 防御：敏感凭据使用 Secret 挂载文件而非环境变量（至少避免 `env` 全局可见），限制 Pod 内进程读取配置的权限；禁止业务容器挂载 docker.sock、privileged 等危险配置，降低逃逸到节点后读取容器元数据的可能。
- 检测：审计 NodePort Service 中出现的 3306/5432 等数据库端口；监控节点 30000–32767 的 MySQL 连接与弱口令爆破；检测 Pod 内异常 `env`/`/proc/1/environ` 读取和数据库直连；节点侧监控 `docker inspect`/`docker exec` 对数据库容器的访问。
- 检测：K8s 审计日志关注创建 NodePort Service、修改 NetworkPolicy、Pod 内 exec 等行为；云上环境可结合安全组/流日志发现节点端口的外部数据库连接。
