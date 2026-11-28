---
id: binary-pwn-sandbox-escape-sgx-attestation-missing-debug-attribute-resign
title: SGX 远程证明漏检 ATTRIBUTES.DEBUG：把 DisableDebug 改为 0 后重签名 enclave，debug 模式下 gdb 读取 KMS 注入的密钥
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: sgx-remote-attestation-missing-debug-attr-resign
aliases:
- SGX 远程证明绕过
- MREnclave 校验不完整
- DisableDebug 重签名
- sgx_sign -resign
- enclave 调试模式取密钥
- SimpleKMS 证明校验
tags:
- sgx
- tee
- remote-attestation
- enclave
- debug-attribute
- kms
- trust-boundary
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:27:23+08:00'
  notes: 已对照原文 llama.sgx.easy 核对：KMS 仅按 MREnclave 注入且未检查 DEBUG attr、Enclave.config.xml DisableDebug 改 0、sgx_sign -resign 命令（openssl genrsa -3 3072/source teesdk/sgx_sign sign ... -resign）、sgx-gdb x g_secret_key 均与原文一致；MRSIGNER 未校验为从原文逻辑推断，卡内已用“或允许自签名”限定；原文未标记版本。PoC 未执行
---

## 一句话结论

当一个 SGX 应用的服务端（KMS）只校验远程证明中的 `MREnclave`/`MRSigner` 而不检查 `ATTRIBUTES.DEBUG` 位时，攻击者可以把 `Enclave.config.xml` 的 `<DisableDebug>` 改为 0、用自己的签名密钥 `sgx_sign -resign` 重新签名 enclave（代码页未变、`MREnclave` 不变），在真实 SGX 机器上以 debug 模式启动；KMS 仍会注入密钥，而攻击者可用 `sgx-gdb` 直接读取 `g_secret_key` 或解密后的 prompt/flag。

## 原理

- **SGX 远程证明应校验什么**：Quote 中的 `MRENCLAVE`（enclave 代码测量）、`MRSIGNER`（签名者）、`ATTRIBUTES`（含 DEBUG、MODE64BIT、PROVISIONKEY 等）、`ISVPRODID`/`ISVSVN`、平台 TCB 状态与 QE 身份。任何一项漏检都可能让攻击者用不合规 enclave 通过证明。
- **DEBUG 位为什么关键**：`ATTRIBUTES.DEBUG=1` 的 enclave 处于调试模式，允许调试器（sgx-gdb）读写 enclave 内存、下断点。SGX 设计上 debug enclave 不应被用于生产密钥；远程证明验证方必须断言 `DEBUG=0`（并检查允许的 CPU 扩展属性）。
- **重签名为什么可行**：`MREnclave` 是 enclave 代码/数据的哈希，只改 `Enclave.config.xml` 中的 `DisableDebug`（影响签名结构里的 ATTRIBUTES 与 SIGSTRUCT，不改变 enclave 页内容）即可保持 `MRENCLAVE` 不变；`MRSIGNER` 会因换签名密钥而变化——案例中 KMS 未严格校验 `MRSIGNER`（或允许自签名），因此重签名后的 enclave 仍被接受。
- **攻击结果**：KMS 认为对端是合法的 `llama_enclave.signed.so`，把加密 prompt 的密钥注入 enclave；攻击者用 `sgx-gdb` 附加到 `Untrusted_app`，在 debug enclave 中直接 `x g_secret_key` 读出明文密钥或解密后的 prompt/flag。
- **根因**：证明验证只做了“测量值匹配”的单点检查，没有按 Intel 建议验证完整的 quote 属性与平台 TCB，也没有把 MRSIGNER 固定为自己的签名者。

## 触发条件

- 目标使用 SGX 远程证明做密钥注入/授权，服务端验证代码存在（缺少 DEBUG 属性检查，或缺少 MRSIGNER/ISV 属性检查）。
- 攻击者能拿到 enclave 二进制与 `Enclave.config.xml`（题目/交付件可获取），并能在本地修改配置、重新签名。
- 攻击者可访问真实支持 SGX 的机器（或目标环境允许运行自签名 enclave；部分云/驱动需白名单）。
- 注入的密钥/敏感数据进入 enclave 后可通过 debug 接口读取（debug enclave + sgx-gdb）。
- 授权测试/CTF 环境。

## 利用步骤

1. 获取 enclave 配置与二进制，确认 `Enclave.config.xml` 中 `<DisableDebug>1</DisableDebug>`。
2. 将其改为 0，生成自己的签名私钥，使用 SDK 工具重新签名：
   `sgx_sign sign -key Enclave_private_test.pem -enclave llama_enclave.signed.so -out llama_enclave.signed.so.1 -config Enclave.config.xml -resign`。
3. 在支持 SGX 的机器上运行 `Untrusted_app` 拉起重签名后的 enclave，完成远程证明并从 KMS 获取密钥/加密 prompt。
4. 用 `sgx-gdb ./Untrusted_app` 附加，在 enclave 内查看全局变量（如 `g_secret_key`）或下断点读取解密后的 prompt/flag。
5. 若 KMS 校验 MRSIGNER，需进一步利用其配置/信任链缺陷；若校验 DEBUG 但漏检其他属性，可尝试构造对应属性的绕过。

## PoC

```xml
<!-- Enclave.config.xml：把调试关闭改为允许 -->
<EnclaveConfiguration>
  <ProdID>0</ProdID>
  <ISVSVN>0</ISVSVN>
  <StackMaxSize>0x40000</StackMaxSize>
  <HeapMaxSize>0x100000</HeapMaxSize>
  <TCSNum>1</TCSNum>
  <DisableDebug>0</DisableDebug>
</EnclaveConfiguration>
```

```bash
openssl genrsa -out Enclave_private_test.pem -3 3072
source /opt/alibaba/teesdk/intel/sgxsdk/environment
sgx_sign sign -key Enclave_private_test.pem \
  -enclave llama_enclave.signed.so -out llama_enclave.signed.so.1 \
  -config Enclave.config.xml -resign

# 运行后附加
sgx-gdb ./Untrusted_app
(gdb) x/32bx g_secret_key
```

说明：结构复现的通用流程，enclave 名称/符号/工具路径按目标调整；仅用于授权测试，不执行。

## 变体与关联

- 变体：除 DEBUG 外，漏检的 `MODE64BIT`、`PROVISIONKEY`、`KSS` 等属性也可能被滥用；漏检平台 TCB 可配合已知 CPU 漏洞。
- 变体：若 KMS 校验 MRSIGNER 但不校验 MRENCLAVE，可换用同签名的旧/弱版本 enclave；反之只校验 MRENCLAVE 时可重签名（本卡）。
- 变体：无法运行 debug enclave 时，转向侧信道、enclave 接口逻辑漏洞或宿主与 enclave 的边界校验缺失。
- 关联：[[binary-pwn-sandbox-escape-enclave-vm-host-error-prototype-chain]]（另一类 enclave/沙箱边界逃逸，但为 JS 引擎 sandbox）；远程证明/密钥注入的可信边界思路可对照云 KMS 卡。
- 边界：验证方完整校验 DEBUG/MRSIGNER/TCB 时失效；SGX 驱动/平台禁止自签名 enclave 或调试模式时也会阻止。

## 检测与防御

- **验证方**：严格校验 quote 的 `ATTRIBUTES.DEBUG=0`、`MRSIGNER` 为预期签名者、`MRENCLAVE`/`ISVPRODID`/`ISVSVN` 与策略一致，并检查 TCB 状态与 QE 身份；拒绝自签名/未授权签名者。
- **密钥策略**：KMS 只向通过完整策略的 enclave 注入密钥；对密钥使用设置用途/次数限制，避免一次泄露长期有效。
- **构建与发布**：生产 enclave 固定 `DisableDebug=1`，签名私钥离线保管；校验发布产物的签名与测量值。
- **检测**：远程证明请求中出现 DEBUG attr、非预期 MRSIGNER/ISV 值；同一 measurement 对应多个签名者；enclave 进程被调试器附加（sgx-gdb/ptrace）的告警。
