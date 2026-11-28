---
id: blockchain-solidity-misnamed-constructor-public-owner-set
title: 构造函数名拼写错误变成公开函数：Fal1out 与 Fallout 差一个字符，任何人调用即可把 owner 改成自己并取走余额
type: scenario
domain: blockchain
path: blockchain/solidity
technique: misnamed-constructor-public-function
aliases:
- Ethernaut Fallout
- 构造函数拼写错误
- Fal1out
- 构造函数名与合约名不一致
- 构造函数可外部调用
tags:
- blockchain
- solidity
- evm
- ethernaut
- access-control
- constructor
- legacy-solidity
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V836
  verified_at: '2026-11-16T00:02:35+08:00'
  notes: 已对照原文逐项核对（合约代码、触发条件、PoC 与关卡目标一致）；未在真实链上复现，PoC 为原文控制台操作的等价攻击合约版
---

## 一句话结论

合约把本应作为构造函数的初始化写成 `function Fal1out()`，与合约名 `Fallout` 相差一个字符，编译器不把它当构造函数而是当成普通 public 函数：部署后任何人都能调用它执行 `owner = msg.sender`，从而接管 owner 并调用 `collectAllocations()` 取走合约余额。

## 原理

- 在旧版 Solidity（0.4.22 之前）中，构造函数就是「与合约同名的、无返回值的 public 函数」。一旦名字拼写与合约名有任何差异，它就不再是构造函数，而是一个普通可调用函数，同时合约本身没有构造函数，部署时不会执行任何初始化。
- 即使在新版编译器下（本例源码声明 `pragma solidity ^0.6.0`），写法 `function Fal1out() public payable` 同样只是一个普通 public 函数；而 `owner` 没有任何初始化路径，部署后保持 `address(0)`。
- 该函数体是 `owner = msg.sender; allocations[owner] = msg.value;`——完全没有调用者限制。攻击者直接调用 `Fal1out()`，owner 变成攻击者。
- 随后 `onlyOwner` 修饰的 `collectAllocations()` 执行 `msg.sender.transfer(address(this).balance)`，把合约余额全部转走。
- 根因是「权限初始化函数可被任意人调用」加上「构造函数缺失/拼写错误未被测试覆盖」：部署脚本与单元测试若不检查部署者是否已是 owner，这类错误会直接上线。

## 触发条件

- 合约中用于初始化的函数名与合约名不一致（拼写错误、大小写差异、数字替换字母如 l→1），且没有其他构造函数/initializer 保护。
- 初始化函数为 public/external，未限制 `msg.sender`，或限制条件可被绕过。
- 合约部署后保留 owner 特权（提款、改参数、升级等）。
- 攻击者能调用该公开函数（链上任何人都可以）。

## 利用步骤

1. 阅读目标源码/ABI，确认存在与合约名近似但不一致的 public 函数（如 `Fal1out`），且合约没有真正的 `constructor`。
2. 直接调用 `Fal1out()`（可附带任意 `msg.value`），函数执行 `owner = msg.sender`。
3. 读取 `owner()` 确认已变为攻击者地址。
4. 调用 `collectAllocations()` 或其它 `onlyOwner` 函数，转走 `address(this).balance`。
5. 若合约还按 `allocations` 记账，可结合 `sendAllocation` 等函数进一步提取。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

interface IFallout {
    function Fal1out() external payable;   // 拼写与合约名 Fallout 不一致的“构造函数”
    function collectAllocations() external;
    function owner() external view returns (address payable);
}

contract Attack {
    function exploit(address payable target) public payable {
        IFallout(target).Fal1out{value: 0}(); // owner = msg.sender
        IFallout(target).collectAllocations(); // onlyOwner 通过，转走余额
    }
}
```

原文步骤：`contract.Fal1out()` 使 owner 变为攻击者，再调用 `collectAllocations` 通关。更直接的方式是直接在控制台调用 `Fal1out()`，无需部署攻击合约。

## 变体与关联

- 变体：大小写差异（`fallout` vs `Fallout`）、形近字符替换（`l`→`1`、`O`→`0`）导致的同类错误；旧编译器只对同名函数识别为构造函数。
- 变体：现代写法把初始化逻辑放在 `initialize()` 中但忘记 `initializer` 修饰符，任何人可重复初始化并改写 owner，与 [[blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun]] 同源。
- 变体：构造函数中调用外部可控地址或使用 `delegatecall`，导致初始化被劫持。
- 关联：[[blockchain-solidity-variable-shadowing-ambiguity]]（命名/声明错误导致权限状态落错位置）。

## 检测与防御

- 审计：核对每个合约是否存在真正的 `constructor`/`initialize`；搜索与合约名高度相似的可调用函数（Levenshtein 距离小、字符替换）。
- 编译期：启用 `solc` 警告；旧代码升级到 `constructor()` 写法；初始化函数使用 OpenZeppelin `initializer`/`reinitializer` 并加 `onlyOwner` 或部署者校验。
- 部署验证：部署脚本断言 `owner() == deployer`，并在集成测试中从第三方地址调用疑似初始化函数，确认权限不变。
- 监控：部署后短时间内出现非部署者调用的初始化交易、owner 变更为陌生地址时告警。
