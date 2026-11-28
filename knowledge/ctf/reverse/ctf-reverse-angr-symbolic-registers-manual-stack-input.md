---
id: ctf-reverse-angr-symbolic-registers-manual-stack-input
title: angr 输入建模：blank_state 跳过输入函数后把 claripy 符号向量注入寄存器与手工布置栈
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-symbolic-registers-manual-stack-input
aliases:
- angr 符号寄存器
- angr 手动布栈
- blank_state 跳过 scanf
- claripy.BVS 寄存器
- stack_push 符号向量
- angr 多输入建模
tags:
- angr
- symbolic-execution
- claripy
- reverse
- ctf
- stack-layout
- registers
- i386
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V701
  verified_at: '2026-11-13T20:18:42+08:00'
  notes: 已对照原文全文与全部 17 张图核对：03 题 start_addr=0x08048980 注入 eax/ebx/edx 与图 10/11 一致(输出 120549966 3438690280 2413091161)；04 题 blank_state=0x08048697、stack_push(ebp)+ebp=esp+esp-=8+push 两符号向量与图 14/15 栈布局及三值输出一致；05 节正文代码确为 04 复制粘贴（Project 指向 04、用 stack_push），而图 17 实际运行日志引用 05_angr_symbolic_memory(0x8048601) 且输出 b'NAXTHGNR' 等 4 字符串值，正文与截图不符，skipped 判断如实；符号内存输入由既有 angr 内存类卡覆盖，0 新增合理。dedup 仅 related(内存/SimFile 载体不同) 无重复链。原文未标版本，未设置 affected_versions；未本机复跑。
---

## 一句话结论

当目标程序把用户输入读入寄存器（如 eax/ebx/edx）或栈上的局部变量、而后才做比较时，用 `blank_state(addr=<输入完成后的指令地址>)` 跳过真实输入函数，再用 `claripy.BVS` 创建 32 位符号向量并赋给 `state.regs.eax/...`，或按 IDA 的栈布局用 `stack_push` 手工布栈（保存 ebp、设 ebp=esp、esp 下移 8、依次 push 两个符号向量），最后用 `explore(find=stdout含"Good Job", avoid=stdout含"Try again")` 即可求解出正确输入；新版 angr 已能自动处理多寄存器输入，可先用 `entry_state` 的简单脚本尝试。

## 原理

- **为什么要跳过输入函数**：`entry_state()` 从程序入口开始执行，会真实执行 `scanf`/`read` 等输入系统调用；对“把输入直接读进多个寄存器/栈变量”的题，angr 旧版本难以自动为多个输入建模（符号化 stdin 的粒度/顺序不易控制），常见做法是从“输入已经完成”的那条指令开始符号执行，绕开输入层。
- **寄存器输入**：`p.factory.blank_state(addr=start_addr)` 在指定地址创建初始状态；`pass1 = claripy.BVS('pass1', 32)` 创建一个 32 位符号位向量，`init_state.regs.eax = pass1` 把它注入寄存器。程序后续对 eax/ebx/edx 做的变换与比较就变成符号约束，求解后 `found_state.solver.eval(pass1)` 得到具体值。示例中三个值被分别读入 eax/ebx/edx，脚本对三个寄存器各注入一个 BVS。
- **栈上局部变量**：32 位 cdecl 下输入通过 `scanf("%u %u", &v1, &v2)` 写到 `[ebp-0x10]`/`[ebp-0xc]` 一类栈槽。跳过 scanf 后这些栈槽没有值，需要手动构造与函数一致的栈帧：`stack_push(init_state.regs.ebp)` 保存调用者 ebp；`init_state.regs.ebp = init_state.regs.esp` 让 ebp 指向刚压入的保存值；`init_state.regs.esp -= 8` 为两个 4 字节局部变量预留空间；再 `stack_push(pass1)`/`stack_push(pass2)` 把两个符号向量写到对应槽位（栈向下增长，push 顺序与槽位地址的对应关系要按 IDA 的 `[ebp-..]` 布局核对）。
- **用输出字符串做判定**：不同题会有多个“Good Job”输出分支，用地址做 find 条件容易漏/写错；定义 `is_good(state) = b'Good Job' in state.posix.dumps(1)`、`is_bad(state) = b'Try again' in state.posix.dumps(1)`，`simgr.explore(find=is_good, avoid=is_bad)` 直接按程序实际输出判定成功/失败，通用性更好，也能用 `avoid=` 跳过已知的复杂/死循环函数减少路径爆炸。
- **版本差异**：angr 更新后对多个输入寄存器的处理已改善，原文实测用 `entry_state()` 的简单脚本也能跑出同一题的答案；因此工程上先试简单脚本，失败再退回 blank_state + 手工注入。
- **为什么需要 offset 计算**：`blank_state` 只设置寄存器和内存，不执行前序 `push ebp; mov ebp,esp; sub esp,...` 的栈帧建立过程；必须按反汇编自己复现这段布局，否则函数读到的局部变量地址与写入位置错位，约束不成立。

## 触发条件

- 目标为无 PIE 的 32 位 ELF（示例为 i386；64 位需换 rax/rbx/rdx 与对应栈宽度），且输入经 `scanf`/`read` 写入寄存器或栈局部变量。
- 已在 IDA 确认输入完成后的指令地址、承载输入的寄存器/栈槽偏移与成功/失败输出字符串。
- 安装 angr 与 claripy（建议独立 virtualenv 避免依赖冲突）。
- 程序可被 angr 符号执行（无复杂反调试/系统调用副作用；复杂函数可用 avoid 跳过）。

## 利用步骤

1. IDA 分析目标：定位输入函数与“输入完成后”的指令地址；记录输入进入哪些寄存器（如 eax/ebx/edx）或栈槽（如 `[ebp-0x10]`、`[ebp-0xc]`），以及成功/失败输出的字符串。
2. 寄存器型：
   ```python
   import angr, claripy
   p = angr.Project("03_angr_symbolic_registers")
   start_addr = 0x08048980           # 输入完成后的地址
   init_state = p.factory.blank_state(addr=start_addr)
   pass1 = claripy.BVS('pass1', 32)
   pass2 = claripy.BVS('pass2', 32)
   pass3 = claripy.BVS('pass3', 32)
   init_state.regs.eax = pass1
   init_state.regs.ebx = pass2
   init_state.regs.edx = pass3
   ```
3. 栈型：按反汇编重建栈帧后 push 符号向量：
   ```python
   init_state = p.factory.blank_state(addr=0x08048697)
   init_state.stack_push(init_state.regs.ebp)   # 保存调用者 ebp
   init_state.regs.ebp = init_state.regs.esp    # ebp 指向保存值
   init_state.regs.esp -= 8                     # 为两个局部变量预留
   pass1 = init_state.solver.BVS('pass1', 32)
   pass2 = init_state.solver.BVS('pass2', 32)
   init_state.stack_push(pass1)
   init_state.stack_push(pass2)
   ```
4. 统一判定与求解：
   ```python
   sm = p.factory.simulation_manager(init_state)
   def is_good(state): return b'Good Job' in state.posix.dumps(1)
   def is_bad(state):  return b'Try again' in state.posix.dumps(1)
   sm.explore(find=is_good, avoid=is_bad)
   if sm.found:
       st = sm.found[0]
       print(st.solver.eval(pass1), st.solver.eval(pass2))  # 寄存器型再 eval pass3
   ```
5. 若原题有多个 Good Job 分支/复杂函数，先加 `avoid=<复杂函数地址>` 或避免进入死循环；求解结果可用 `posix.dumps(0)` 对照程序实际输入回显。
6. 新版 angr 可先试极简版：
   ```python
   p = angr.Project("03_angr_symbolic_registers")
   sm = p.factory.simulation_manager(p.factory.entry_state())
   sm.explore(find=is_good, avoid=is_bad)
   print(sm.found[0].posix.dumps(0))
   ```
   失败再回到 blank_state + 手工注入。

## PoC

寄存器注入最小脚本：

```python
import angr, claripy
p = angr.Project("03_angr_symbolic_registers")
init_state = p.factory.blank_state(addr=0x08048980)
pass1 = claripy.BVS('pass1', 32)
pass2 = claripy.BVS('pass2', 32)
pass3 = claripy.BVS('pass3', 32)
init_state.regs.eax = pass1
init_state.regs.ebx = pass2
init_state.regs.edx = pass3
sm = p.factory.simulation_manager(init_state)
sm.explore(find=lambda s: b'Good Job' in s.posix.dumps(1),
           avoid=lambda s: b'Try again' in s.posix.dumps(1))
st = sm.found[0]
print(st.solver.eval(pass1), st.solver.eval(pass2), st.solver.eval(pass3))
```

说明：示例成功时终端输出三个十进制/十六进制值；栈型脚本把 `init_state.regs.*` 注入换成 `stack_push` 布栈。原文未在本机逐题复跑记录求解耗时。

## 变体与关联

- 变体（全局数组/内存输入）：直接在全局地址 `state.memory.store(addr, BVS(...))`，或按 05 类题目提供的多输入 `%s %s %s %s` 布局约束内存；堆指针输入见 [[ctf-reverse-angr-symbolic-dynamic-memory-fake-pointer]]，文件输入见 [[ctf-reverse-angr-simfile-symbolic-file-input]]。
- 变体（路径爆炸）：逐字节比较循环导致 2^N 分叉时，改为在比较函数入口停下、从解状态内存 load 期望字符串并加约束，见 [[ctf-reverse-angr-constraints-avoid-path-explosion]]。
- 变体（减少搜索空间）：`explore(find=..., avoid=<大函数/死循环地址>)` 跳过与判定无关的复杂函数，原文示例中不对超大 main 做反编译、直接 avoid 复杂分支。
- 关联：CodeQL/符号执行之外的逆向工具卡；具体题目的环境依赖（angr 版本、Python 3）需按实际机器调整。
- 边界：64 位需换寄存器名与 8 字节栈槽；有反调试/外部调用/环境检测时 blank_state 可能失效；手工布栈的偏移必须与反汇编严格一致，否则约束不成立。

## 检测与防御

- CTF 场景无防御。
- 工程对抗：对符号执行添加环境指纹/反调试、引入不可建模的外部调用与复杂系统交互、超长逐字节比较循环造成路径爆炸、时间/随机数依赖等，提高符号求解成本（angr 也可用 `avoid`/约束优化部分缓解）。
