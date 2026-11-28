---
id: blockchain-solidity-assembly-return-early-termination-optimizer-storage-write-removal
title: Solidity 内联汇编 return(0,0) 终止整个外部调用 + 优化器删除条件早退路径上的存储写入：篡改合约状态判定
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-assembly-return-call-termination-optimizer-storage-write-removal
aliases:
- Solidity assembly return
- return(0,0) 提前返回
- 优化器删除存储写入
- Storage Write Removal Bug
- HappyTree
- Merkle 验证高度缺失
tags:
- solidity
- evm
- assembly
- optimizer
- storage-write-removal
- merkle
- smart-contract
- audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:28:16+08:00'
  notes: 已对照原文 HappyTree 核对：考点为 Merkle 验证未校验叶子高度可拿内部/根节点当叶子凑第 4 片、assembly return(0,0) 终止整个消息调用使 x=i 被跳过、优化器 Storage Write Removal 删除条件早退路径上的存储写入使 x=2，最终 x==2&&y==4；原文未给出完整 PoC，卡内为结构示意；原文未标记编译器版本区间。PoC 未执行
---

## 一句话结论

Solidity 合约在内联汇编中执行 `return(0, 0)` 会以 EVM `RETURN` 结束**整个消息调用**（而非只退出当前函数），使同一调用中其后的状态赋值被跳过；再叠加 Solidity 优化器在“条件早退路径”上把看似冗余的存储写入当作死代码删除（Storage Write Removal Bug），可以让合约最终状态的取值与源码肉眼阅读的预期不一致，从而满足 `x == 2 && y == 4` 之类的解题/越权条件。

## 原理

- **`assembly { return(0,0) }` 的语义**：Solidity 内联汇编里的 `return` 对应 EVM 的 `RETURN` 指令，它会立即结束当前外部调用/消息帧并返回数据；它不会像高级语言的 `return` 那样只退出当前函数。因此若函数 `g()` 在条件分支里 `return(0,0)`，而它被同一外部调用内的 `a()` 以内部调用方式调用，则 `a()` 中调用点之后的代码（例如 `x = i`）不会执行，调用者看到的是 `a()` 提前返回。
- **优化器的死代码判断**：Solidity 优化器会对存储写入做活跃性分析。在“先写 `x = 1`，随后某条件分支提前终止（return/revert）”的程序流中，优化器可能认为该写入在终止路径上不可观察而将其删除，即使另一条路径（或调用者）之后会读取 `x`。这是已知的 Storage Write Removal 类优化器缺陷/边界（原文引用出题人分析）。
- **组合效果**：源码层面 `x` 应被赋成某个值；实际运行时，一方面 `assembly return` 跳过了后续赋值，另一方面优化器又删除了另一处赋值，最终 `x` 保持一个“看似不可能”的旧值。攻击者/解题者据此构造输入，使 `x == 2` 与 `y == 4` 同时成立。
- **Merkle 验证的配合**：该题 `verify` 未检查叶子的高度/层级，内部节点或根节点可以被当作叶子提交（与“Merkle 树第二原像/内部节点伪造叶子”同源），从而在只给出 3 片叶子的情况下凑出第 4 片、让 `y == 4`。
- **根因**：合约把安全判定建立在“源码可读的赋值顺序”上，但 EVM 的内联汇编控制流与编译器优化会改变实际执行语义；审计时必须按编译产物/优化后行为验证，而不是只读高层代码。

## 触发条件

- 合约使用内联汇编 `return`/`revert` 做提前退出，且调用方在同一交易中还有依赖后续赋值的逻辑。
- 使用存在 Storage Write Removal 行为的 Solidity 编译器/优化器设置（特定版本与 `--optimize` 组合），或代码写法触发该优化边界。
- 状态判定依赖的变量在该控制流下未被正确赋值，而检查逻辑仍读取旧值。
- Merkle/树形验证未校验叶子的层级/索引，允许内部节点充当叶子（常用于凑数量/伪造证明）。
- 攻击者可构造交易输入触发上述路径。

## 利用步骤

1. 审计合约中的内联汇编 `return`/`revert`，标出被它们提前终止的调用及其后本应执行的赋值。
2. 用目标编译器版本与优化设置编译，比较源码预期与优化后字节码/实际执行（可用 Foundry/Hardhat 测试或反编译）是否删除了存储写入。
3. 构造输入走“提前终止 + 被删除写入”的组合路径，观察判定变量是否保持旧值。
4. 结合 Merkle 验证缺陷，用内部节点/根节点充当叶子补齐所需数量，使计数条件成立。
5. 触发 `isSolved`/权限检查，验证状态判定被绕过；在真实合约中对应未授权状态变更/资金提取等影响。

## PoC

```solidity
// 结构示意：内联汇编 return 结束整个调用，跳过 x = i
function a(uint i, uint y) external {
    g(false);       // g 内部 assembly { return(0,0) } 会终止本次外部调用
    x = i;          // 实际不会执行
}

function g(bool ok) internal {
    if (!ok) {
        assembly { return(0, 0) }   // EVM RETURN：结束整个消息调用
    }
}

// 优化器边界示意：条件早退路径上的 x = 1 可能被当作死代码删除
function h(bool early) external {
    x = 1;
    if (early) { assembly { return(0, 0) } }
    x = 2;
}
```

说明：结构复现的通用示例，编译器版本与优化设置按目标调整；仅用于授权测试，不执行。

## 变体与关联

- 变体：`assembly { revert(0,0) }`、`invalid()`、`selfdestruct` 等终止指令同样会改变后续赋值语义；内联汇编中的 `return` 与高级 `return` 混用是审计重点。
- 变体：除存储写入删除外，优化器还可能删除“仅在一路径可观察”的事件/外部调用；以编译产物为准做差分测试。
- 变体：Merkle 验证的另一类问题是叶子高度/索引缺失、重复叶子、空树根等，可单独成链。
- 关联：[[blockchain-solidity-merkle-tree-second-preimage-internal-node-forged-leaf]]（Merkle 内部节点当叶子的通用问题）；[[blockchain-solidity-private-state-storage-read]]（存储布局与读取）；[[blockchain-solidity-proxy-storage-collision-multicall-admin-hijack]]（存储写语义影响权限判定）。
- 边界：不使用优化器、编译器已修复、合约用高级 `return` 且无跨函数提前终止、判定变量在每条路径都被重新赋值时失效；原文未给出完整 PoC，需按目标合约编译验证。

## 检测与防御

- **代码审计**：搜索内联汇编 `return`/`revert`/`selfdestruct`，逐个确认其影响的外部调用边界；不要假设高级语义。
- **编译验证**：固定编译器版本与优化设置，用测试覆盖“提前终止”分支，比较源码预期与实际存储状态；对关键状态机做形式化/模糊测试。
- **合约设计**：避免在会被内联汇编提前终止的调用之后依赖赋值；把状态更新放在终止指令之前或拆分为独立交易；Merkle 验证校验叶子索引/高度/树深。
- **升级与监控**：关注 Solidity 优化器相关修复版本，升级后回归测试；对链上异常状态变更做监控与告警。
