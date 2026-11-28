---
id: cloud-metadata-cvm-command-exec-cam-credential
title: AK/SK 具备 CVM 命令执行权限时经实例元数据读取腾讯云 CAM 角色临时凭据
type: scenario
domain: cloud
path: cloud/metadata
technique: cvm-command-exec-metadata-cam-credential
aliases:
- 腾讯云元数据
- metadata.tencentyun.com
- cam/security-credentials
- 云助手命令执行提权
- 实例角色临时凭据
- 云 AK/SK 后利用
tags:
- cloud
- tencent-cloud
- metadata
- cam
- temporary-credentials
- command-execution
- runcommand
- post-exploitation
- privilege-escalation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V724
  verified_at: '2026-11-14T03:29:16+08:00'
  notes: 已对照原文与图02核对：执行命令 get metadata.tencentyun.com/latest/meta-data/cam/security-credentials、169.254.0.23、200 OK、Length 4 [text/plain] 保存成功均与截图一致；实例列表『是否可执行命令=true』亦与卡内描述一致。角色凭据 JSON 及后续 tccli 调用原文未展示，卡内已如实注明属官方接口行为推演，需实网复核；未实网验证。
---

## 一句话结论

当泄露的云 AK/SK 具备向 CVM 下发命令的权限（如云助手 RunCommand 一类接口）时，在实例内请求元数据服务 `http://metadata.tencentyun.com/latest/meta-data/cam/security-credentials` 即可获取实例绑定的 CAM 角色名，再按官方元数据路径取该角色的临时凭据（TmpSecretId/TmpSecretKey/Token），把「借实例执行命令」升级为「以实例角色身份调用云 API」，角色权限往往比原密钥更大。

## 原理

- **元数据服务只认「请求来自实例内」**：腾讯云 CVM 的链路本地元数据地址为 `169.254.0.23`（域名 `metadata.tencentyun.com`），实例内的任意进程都能无签名访问；服务端不区分进程、用户或来源应用，因此能执行命令就等于能读元数据。
- **实例角色凭据的获取路径是固定的**：`GET /latest/meta-data/cam/security-credentials` 返回实例绑定的 CAM 角色名，再 `GET /latest/meta-data/cam/security-credentials/<角色名>` 返回该角色的临时凭据 JSON（含 TmpSecretId、TmpSecretKey、Token 与过期时间）。
- **为什么 AK/SK 的命令执行权限等价于主机控制**：CVM 的命令执行类接口（云助手 TAT 的 RunCommand 等）由控制面把命令投递到实例内的 agent 执行，攻击者持有对应 AK/SK 即可在目标机上运行任意命令，进而在实例内读取元数据、配置文件与本地凭据。
- **为什么值得多走这一步**：实例角色通常被授予访问 COS、CVM、监控、日志等服务的策略，以支撑实例上的应用运行；它常比泄露的、可能只用于某个业务 API 的 AK/SK 权限更宽。拿到角色临时凭据后可以枚举/操作更多资源（桶读写、实例管理、控制台接管等）。
- **本文的验证边界**：原文是工具介绍，截图只展示通过工具在实例上执行 `wget metadata.tencentyun.com/latest/meta-data/cam/security-credentials`，输出显示解析到 `169.254.0.23`、HTTP 200、响应体为 4 字节 text/plain（即角色名）并保存成功；未展示角色凭据 JSON 及后续 API 调用。因此「命令执行 → 元数据可达 → 取得角色名」有截图佐证，凭据解析与使用按腾讯云官方元数据接口行为推演，需实网复核。

## 触发条件

- 持有具备 CVM 命令执行类 API 权限（如云助手 RunCommand/远程命令）的 AK/SK，或已通过其他手段能在实例内执行命令。
- 目标 CVM 绑定了 CAM 角色（实例角色），且元数据服务未被加固/限制（未启用元数据访问控制或进程白名单）。
- 实例内可访问 `metadata.tencentyun.com`（默认内网可达）。

## 利用步骤

1. 用 AK/SK 枚举实例并确认命令执行通道可用（原文工具实例列表直接显示「可否执行命令 true」，并有「执行命令」入口）。
2. 下发命令 `wget metadata.tencentyun.com/latest/meta-data/cam/security-credentials`（或 curl），获取返回的角色名。
3. 再请求 `http://metadata.tencentyun.com/latest/meta-data/cam/security-credentials/<角色名>`，取得临时凭据 JSON。
4. 用临时凭据执行 `tccli sts GetCallerIdentity` 确认角色身份，再按角色策略枚举与操作 COS/CVM/CAM 等资源（读写桶、重置实例密码、创建子账号等）。
5. 若元数据被加固，转向实例内的其他凭据来源：云助手 agent 配置、应用配置文件、环境变量中的长期密钥。

## PoC

原文工具界面下发的命令（截图显示执行成功）：

```bash
wget metadata.tencentyun.com/latest/meta-data/cam/security-credentials
```

输出显示解析到 `169.254.0.23`、`200 OK`、`Length: 4 [text/plain]`，文件 `security-credentials` 保存成功（4 字节即角色名）。

后续按官方元数据路径取凭据（原文未展示，属接口推演）：

```bash
curl http://metadata.tencentyun.com/latest/meta-data/cam/security-credentials
curl http://metadata.tencentyun.com/latest/meta-data/cam/security-credentials/<角色名>
```

## 变体与关联

- AWS 对应路径为 `http://169.254.169.254/latest/meta-data/iam/security-credentials/`（IMDSv2 需先取 token）；阿里云 ECS 为 `/latest/meta-data/ram/security-credentials/<role>`。思路相同：能进实例就能拿实例角色凭据。
- 通过 Web SSRF 读元数据（库内已有 UEditor catchimage、IMDSv2 等卡）与本卡的区别是获取通道：本卡由云 API 命令执行进入实例后读取，不依赖应用层 SSRF。
- 拿到临时凭据后的利用可衔接库内腾讯云凭据相关卡（如 CVM 密码重置、COS 桶操作），形成「泄露 AK/SK → 命令执行 → 角色凭据 → 资源接管」的完整链。

## 检测与防御

- CAM 最小权限：严格控制 `cvm:RunCommand`/云助手相关权限，避免业务密钥拥有跨实例命令执行能力。
- 实例角色最小权限，按实例职责收窄 COS/CVM 权限；不要给实例角色授予 IAM/CAM 管理或跨资源通配。
- 启用云厂商的元数据访问加固（限制可访问元数据的进程/用户或关闭不必要的元数据端点）。
- 审计与告警：监控命令执行类 API 的调用来源、频率与命令内容；对实例内访问元数据目录的非常规进程（wget/curl 拉取 cam/security-credentials）做告警。
- 临时凭据短有效期与异常调用检测，发现异常立即吊销实例角色。
