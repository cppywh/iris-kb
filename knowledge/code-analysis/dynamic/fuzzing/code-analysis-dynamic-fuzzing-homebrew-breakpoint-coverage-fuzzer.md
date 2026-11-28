---
id: code-analysis-dynamic-fuzzing-homebrew-breakpoint-coverage-fuzzer
title: 自制断点覆盖率引导 fuzzer：IDA 导出基本块偏移作断点图、调试器逐块命中统计、crash_ip-base 去重与变异池/轮盘赌选种
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: debugger-breakpoint-coverage-homebrew-fuzzer
aliases:
- vsf fuzzer
- 自写 fuzzer
- 断点覆盖率 fuzzer
- IDA 基本块断点图
- crash ip 去重
- 轮盘赌 选种
- 简单覆盖率引导 fuzzing
tags:
- fuzzing
- coverage-guided
- ida
- debugger
- ptrace
- crash-dedup
- mutation
- corpus
- python
- go
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V708
  verified_at: '2026-11-13T23:10:28+08:00'
  notes: 已对照原文及唯一 1 图核对；流程/参数与 vsf 源码逐段一致（断点覆盖率、ip-base-1 crash 去重、回填与轮盘赌）；修正 crash_ip 表述并补充原文证据边界（文章未附实际运行日志/覆盖率/crash 样本，唯一图为回填分布直方图，未独立实测）
---

## 一句话结论

在不想做编译期插桩、也没有 AFL/libFuzzer 环境时，可以用“调试器断点”实现一个最小可用的覆盖率引导 fuzzer：先用 IDA 脚本把目标 `.text` 中每个函数的基本块起始地址导出成 `base` 相对偏移表，运行时在 `base+offset` 批量下断，每命中一个断点就把 `ip-base-1` 记入 `trace` 集合作为覆盖率反馈；崩溃样本按 `crash_ip`（即 `ip-base-1` 的基址相对偏移）去重（消除 ASLR 后同源崩溃只留一份），变异器做 bit/byte flip、魔数写入、块增删，选种用“新覆盖样本入池 + 指数分布回填 + 轮盘赌按 trace 长度加权”的遗传策略迭代，即可在没有插桩的情况下跑通 coverage-guided fuzzing。

## 原理

- **断点即覆盖率探针**：覆盖率引导 fuzzer 需要“本次输入命中了哪些代码块”的反馈。没有插桩时，可把每个基本块起始地址下 `int3`/硬件断点；每次 `SIGTRAP` 取 `ip`，回退到断点地址并记录 `ip - base - 1`（`getInstrPointer()` 返回指令地址+1）到一个 `set`。`len(trace)/len(bpmap)` 即近似块覆盖率。
- **IDA 生成断点图**：遍历 `.text` 段所有非库函数，用 `idaapi.FlowChart` 取每个基本块 `bb.start_ea`，减去 `.text`/模块基址输出十六进制偏移；跳过 `_start`、`_init`、`__libc_csu_init` 等噪声函数。运行时 `base` 从进程内存映射中“权限含 x 且 pathname 等于目标文件名”的段起始地址取得（`vmmap` 同理），加偏移下断，天然兼容 PIE/ASLR。
- **崩溃去重**：`SIGSEGV` 时记录 `crash_ip = proc.getInstrPointer() - base - 1`；不同 ASLR 下同一崩溃点地址不同，但相对基址偏移相同，用偏移作 key 只保留第一份 Crash 输入，避免 crashes 目录被同源样本淹没。
- **变异与选种**：变异算子包括 `bit_flip`（与 1/2/4/…/128 异或，随机选 4~64 个位置）、`byte_flip`（异或随机 8 位）、`magic_number`（写入 0x00/0x7F/0xFF/0x7FFFFFFF/0x80000000 等边界值，先做越界保护）、`add_block`/`remove_block`（插入/删除随机长度字节）。每轮把核心语料 + 本轮产生新覆盖的样本放进 `pool`，`pool` 中每个样本再变异 10 份；`pool` 不足 100 时按 `random()*random()*len(corpus)`（指数分布，索引越靠前越容易被选中，corpus 已按 trace 长度降序）回填。
- **轮盘赌改进**：`random()*random()` 只按排序后的位置加权，忽略了 trace 的实际大小（极端情况 100 条覆盖的样本被选概率可能低于大量 trace=1 的样本）。改为按 `fitness=trace 长度` 的轮盘赌选择（概率 `fit/sum(fit)`），覆盖越多的样本被选概率越大，遗传策略更合理。
- **为什么成立**：调试器是用户态可用的最强观测点，`ptrace`/调试 API 能拿到每次断点和异常；只要目标能被调试运行，就能构造“执行→观测→反馈→变异”的闭环，不依赖编译器或源码。

## 触发条件

- 有目标可执行文件与可控的输入文件（命令行参数/文件/stdin 均可，本例为“目标 + 文件路径”）。
- 能在当前环境调试运行目标（无强反调试/沙箱；Linux ptrace 或 Windows 调试 API 可用）。
- 有 IDA（或其它能枚举基本块的静态分析工具）导出偏移表。
- 接受较低性能（断点/逐次进程启动远慢于插桩 fuzzer），用于学习或小目标。

## 利用步骤

1. IDA 脚本遍历 `.text` 函数与 `FlowChart` 基本块，输出 `bb.start_ea - base` 的十六进制偏移到文件，作为 `bpmap`。
2. 初始化变异器：载入核心语料 `core`，准备 `trace/corpus/pool/samples` 四个容器，实现 `__iter__/__next__` 迭代协议。
3. 每轮 `_fit_pool`（核心样本 + 新覆盖样本入池 + 不足 100 时指数分布回填）→ `_mutate_pool`（每个池样本变异 10 份）。
4. 对每个变异样本：写临时文件 → 启动目标并 attach → 读内存映射取 `base` → 在 `base+offset` 下断 → `cont` 循环处理 `SIGTRAP`（记录命中并回退 ip）、`SIGSEGV`（按 `ip-base-1` 去重保存 crash）、进程退出。
5. `mutator.update_corpus(sample, trace)` 回收覆盖率；打印 `len(trace)/len(bpmap)` 覆盖率，继续下一轮直到用户中断。
6. 可选优化：把选种改成轮盘赌；用 Go 重写时直接用子进程退出错误判断 crash（牺牲准确性换简单）。

## PoC

```python
# 1) IDA：导出基本块偏移（.text 内非库函数）
base = idaapi.get_segm_by_name(".text").start_ea
for func_ea in idautils.Functions(base, idaapi.get_segm_by_name(".text").end_ea):
    func = idaapi.get_func(func_ea)
    if func is None or func.flags & idaapi.FUNC_LIB:
        continue
    output = ""
    for bb in idaapi.FlowChart(func):
        output += "0x{:x} ".format(bb.start_ea - base)
    print(output)

# 2) 调试执行：断点覆盖率 + crash 去重
def execute_fuzz(dbg, data, bpmap):
    trace = set()
    pid = debugger.child.createChild([config['target'], config['file']], no_stdout=True, env=None)
    proc = dbg.addProcess(pid, True)
    base = get_base(proc.readMappings())
    for offset in bpmap:
        proc.createBreakpoint(base + offset)
    while True:
        proc.cont()
        event = dbg.waitProcessEvent()
        if event.signum == signal.SIGSEGV:
            crash_ip = proc.getInstrPointer() - base - 1
            if crash_ip not in crashes:
                crashes[crash_ip] = data          # 按相对偏移去重
            proc.detach(); break
        elif event.signum == signal.SIGTRAP:
            ip = proc.getInstrPointer()
            proc.findBreakpoint(ip - 1).desinstall()
            proc.setInstrPointer(ip - 1)          # 回退到断点指令
            trace.add(ip - base - 1)
        elif isinstance(event, debugger.ProcessExit):
            proc.detach(); break
    return trace

# 3) 变异算子
def mutate_sample(sample):
    _sample = sample[:]
    f = random.choice([bit_flip, byte_flip, magic_number, add_block, remove_block])
    f(random.choice(range(len(_sample))), _sample)
    return _sample

# 4) 轮盘赌选种（替代 random()*random() 位置加权）
def roulette_wheel_selection(population, fitness):
    total = sum(fitness); r = random.random(); acc = 0
    for item, fit in zip(population, fitness):
        acc += fit / total
        if r <= acc:
            return item
    return population[-1]

# 5) 主循环
for sample in mutator:            # __next__: fit_pool -> mutate_pool -> pop sample
    save_file(sample)
    trace = execute_fuzz(dbg, sample, bp_map)
    mutator.update_corpus(sample, trace)
    print('Coverage {:.2f}%'.format(len(trace) / len(bp_map) * 100))
```

## 变体与关联

- **Go 重写版**：用 `os/exec` 启动目标，子进程 `Wait()` 返回错误即视为 crash 写文件；变异用 `rand.Perm(len(data)-8)[:flips]` 选位置、`FLIP_RATIO=0.01` 控制翻转数量、`FLIP_ARRAY`/`MAGIC_VALS` 与 Python 版同源。实现简单但会把非崩溃错误也记成 crash。
- **与库内工具链对比**：`code-analysis-dynamic-fuzzing-afl-*`、`libfuzzer-*`、`go-fuzz-*` 是工业级插桩/覆盖率方案；本卡是“无插桩、断点观测”的教学级实现，适合闭源/小目标或理解覆盖率反馈原理。
- **崩溃分析**：去重后的 crash 输入可交给 ASAN/gdb 复现；本卡只负责发现，不包含根因分析。
- 若目标带反调试，需先处理反调试（见库内反调试卡）或改用 QEMU/快照 fuzzing。
- **原文证据边界**：文章为 vsf 源码解读与算法分析，未附实际 fuzz 运行日志、覆盖率数据或 crash 样本；断点统计、`ip-base-1` 去重与回填分布等细节均来自其引用的源码，唯一截图（`random()*random()*len(corpus)` 分布直方图）只佐证回填选种分布分析，本卡未独立实测该 fuzzer。

## 检测与防御

- 防御视角：该 fuzzer 依赖可调试运行与可观察的崩溃；加固目标（启用 ASLR/PIE 仅增加去重难度、不阻止 fuzz）、反调试、限制崩溃信息输出可提高成本，但无法替代代码审计与内存安全修复。
- 性能与效果：断点方案每次执行都要起进程并频繁 trap，吞吐极低；真实项目应使用 AFL++/libFuzzer 等插桩 fuzzer。
- 工程注意：变异器需做越界保护（如 `magic_number` 的 `index > len - len(magic)` 回退），否则会引入与目标无关的 fuzzer 自身错误。
