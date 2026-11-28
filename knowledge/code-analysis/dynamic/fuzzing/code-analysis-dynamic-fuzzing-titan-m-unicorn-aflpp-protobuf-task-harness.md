---
id: code-analysis-dynamic-fuzzing-titan-m-unicorn-aflpp-protobuf-task-harness
title: AFL++ Unicorn 模式仿真 Titan M 固件任务：place_input_callback 内存注入 + libprotobuf-mutator 结构化变异，命中 Keymaster ImportKey 越界写
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: titan-m-firmware-unicorn-aflpp-place-input-protobuf-mutator-task-fuzz
aliases:
- AFL++ Unicorn 模式
- Titan M 仿真模糊测试
- place_input_callback
- libprotobuf-mutator 固件 fuzz
- EC 固件任务 fuzz
- UC_ERR_WRITE_UNMAPPED
tags:
- fuzzing
- afl
- unicorn
- firmware
- titan-m
- protobuf
- libprotobuf-mutator
- emulation
- arm32
- keymaster
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V751
  verified_at: '2026-11-14T12:03:07+08:00'
  notes: 已对照原文核对：AFL++ Unicorn 模式 place_input_callback 注入、AOSP proto + libprotobuf-mutator 结构化变异、Keymaster/Identity/Weaver 三任务、忽略 AVB、SPI fuzz 无显著结果、UC_ERR_WRITE_UNMAPPED 发现 CVE-2022-20233、硬件 hook/仅检测仿真错误/无全系统仿真三局限、memcpy 从 0x0 Boot ROM 读取的启发式钩子均一致；已把 Radamsa 明确归回黑盒阶段（原文如此）。afl-fuzz -U 为概念示意。未实际运行 harness。
---

## 一句话结论

对只有固件镜像、无源码且大量硬件依赖的安全芯片，用 Unicorn 只仿真 CPU 并把 AFL++ 的每次输入写进模拟内存（`place_input_callback`），配合 `libprotobuf-mutator` 按 AOSP 的 protobuf 定义做结构化变异，可以在笔记本上对单个 task 做覆盖率引导 fuzz；该方法在 Titan M 的 Keymaster `ImportKey` 路径打出 `UC_ERR_WRITE_UNMAPPED`，发现了 CVE-2022-20233。

## 原理

- **仿真目标**：Titan M 固件公开可得，逆向确认其基于 ChromeOS EC OS——task 固定栈、无堆、内存布局静态。Unicorn 基于 QEMU 只做 CPU 仿真、不做全系统仿真，脚本可控、易与 AFL++ 集成，正好适合这种简单 OS。
- **AFL++ unicorn 模式**：每个 test case 通过 `place_input_callback` 把输入写到目标内存的固定地址；仿真执行后由覆盖率反馈驱动变异。除回调与 harness 初始化外不需要额外插桩。
- **结构化变异**：Android 与芯片间多数 task 用 Protobuf 序列化；用 AOSP 中的 `.proto` 定义配合 `libprotobuf-mutator` 作为自定义 mutator，比裸字节变异更快进入深层解析路径。（原文黑盒模糊测试阶段对不使用 Protobuf 的旧 task 用了 Radamsa；仿真阶段插入的是 libprotobuf-mutator。）
- **任务切分**：分别仿真 `Keymaster`、`Identity`、`Weaver` 三个 task 单独 fuzz；忽略 AVB（暴露面有限、多数交互发生在 bootloader 模式），SPI 功能 fuzz 也没有显著结果。
- **为何能发现漏洞**：仿真里能观察内部结构与指令级行为，覆盖反馈比黑盒细；Keymaster `ImportKey` 把 `DIGEST` 参数的 `integer` 当 32 位偏移执行 `strb`，偏移越界时 Unicorn 报 `UC_ERR_WRITE_UNMAPPED`，直接给出崩溃点。
- **局限**：硬件相关函数必须 hook，降低覆盖率；只能检测导致 Unicorn 错误的缺陷（如未映射写），会漏掉页内溢出/off-by-one 等不触发仿真错误的漏洞；无全系统仿真会漏掉依赖其它任务/硬件的路径（作者用它复现已知漏洞时漏掉了一个，原因即在于此）。为弥补可加启发式钩子，例如监视「最终从映射在 0x0 的 Boot ROM 读数据的 `memcpy` 调用」；钩子拖慢速度，需要与自由运行权衡。
- **与黑盒对照**：黑盒（nosclient 经内核驱动与芯片通信）只能凭返回码/崩溃判断，几分钟后才见到崩溃、只触及表面结构；仿真能看到内部状态与覆盖率。

## 触发条件

- 目标是可获取固件镜像的嵌入式设备（安全芯片/EC 等），且逆向到足以定位 task 入口、消息解析与内存映射。
- 能构建包含 unicorn 模式的 AFL++ 与 Unicorn harness；拥有协议 `.proto` 定义（或按逆向结果自写）。
- 仅用于授权测试与自有设备研究。

## 利用步骤

1. 逆向固件：识别 OS task 模型、内存映射（如 Boot ROM 映射在 0x0）、各 task 的消息类型与入口点。
2. 写 Unicorn harness：映射固件段与输入缓冲区，初始化 task 上下文，实现 `place_input_callback` 把 fuzz 输入写入固定内存地址。
3. hook 硬件相关函数与异常路径；对 `memcpy` 等敏感调用加启发式监视（如 src 落在 Boot ROM 0x0 时告警/中断）。
4. 选择 task（Keymaster/Identity/Weaver），用 AOSP `.proto` + `libprotobuf-mutator` 生成结构化输入并运行 AFL++ unicorn 模式。
5. 分诊 `UC_ERR_*` 崩溃：例如 Keymaster `ImportKey` 的 `strb` 触发 `UC_ERR_WRITE_UNMAPPED`，回溯到 `DIGEST` 参数 `integer` 被当作 32 位偏移使用。
6. 用最小消息在真机黑盒通道（nosclient）复现，确认真实固件行为一致。

## PoC

```c
// AFL++ unicorn 模式 harness 关键部分（伪代码）
size_t place_input_callback(uc_engine *uc, const uint8_t *input, size_t len, void *ctx) {
    uc_mem_write(uc, INPUT_BUF_ADDR, input, len);  // 每次测试用例写入模拟内存
    return len;
}

// fuzz 目标：单个 task 入口；输入按 .proto 结构化变异
// 崩溃示例：ImportKeyRequest 中 DIGEST integer=40706 -> strb [buffer+0x9f02]
//          => UC_ERR_WRITE_UNMAPPED，定位到未校验完整 32 位偏移的越界写
```

```text
# 运行形态（概念示意）
afl-fuzz -U -i corpus -o out -- ./harness @@   # -U 启用 unicorn 模式，harness 内加载固件并注册回调
```

## 变体与关联

- 变体：硬件依赖重的固件可用 QEMU 全系统仿真；只需审计单个解析函数时可用纯用户态 harness 直接调用。
- 变体：更换结构化 mutator（protobuf、自定义状态机等）以提升深层路径命中率。
- 关联：[[binary-pwn-rop-titan-m-keymaster-importkey-digest-offset-oob-request-pointer-rop]]（同一漏洞的完整利用链）、[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（AFL QEMU 模式对照）、[[code-analysis-dynamic-fuzzing-libfuzzer-cpp-harness-crash-repro]]（harness 构造与崩溃复现基础）。

## 检测与防御

- 这是研究侧方法；防守方可自建同类仿真 fuzz，在固件发布前发现内存损坏问题，并在模拟器中加未映射访问/边界断言。
- 局限说明：只能发现导致 Unicorn 错误的缺陷，需结合静态审计与 sanitizer 类钩子覆盖页内问题；硬件 hook 会降低覆盖率。
- 说明：原文给出了方法、任务范围与崩溃类型，但未附完整 harness 代码，confidence medium。
