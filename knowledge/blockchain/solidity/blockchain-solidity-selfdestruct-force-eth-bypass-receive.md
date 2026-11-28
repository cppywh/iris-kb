---
id: blockchain-solidity-selfdestruct-force-eth-bypass-receive
title: selfdestruct 强制转账绕过 receive/fallback：向没有任何 payable 入口的合约强塞 ETH，可污染基于 address(this).balance 的记账
type: scenario
domain: blockchain
path: blockchain/solidity
technique: selfdestruct-forced-ether-balance
aliases:
- Ethernaut Force
- selfdestruct 强制转账
- 强塞以太币
- force-feed ether
- 合约余额污染
tags:
- blockchain
- solidity
- evm
- ethernaut
- selfdestruct
- balance-manipulation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V836
  verified_at: '2026-11-16T00:02:50+08:00'
  notes: 已对照原文逐项核对（合约代码、触发条件、PoC 与关卡目标一致）；未在真实链上复现，PoC 为原文控制台操作的等价攻击合约版
---

## 一句话结论

`selfdestruct(target)` 会把合约余额直接记到目标地址，不执行目标代码、不触发 receive/fallback。即使目标合约没有任何 payable 函数、明确拒绝收款，攻击者也能部署一个带余额的合约并自毁，把 ETH 强行塞进目标；对用 `address(this).balance` 做会计、门槛或定价的合约，这会破坏其余额假设。

## 原理

- EVM 中一个地址的 ETH 余额可以被外部改变，而不需要该地址（合约）同意：`selfdestruct(payable target)` 在销毁当前合约时，把剩余余额整体转给 target，这一步是 EVM 层面的余额变更，不调用目标合约的代码。
- 常规转账路径 `transfer`/`send`/`call{value}` 会触发目标的 receive/fallback，合约可以在其中 `revert` 拒绝收款；`selfdestruct` 绕过这一层，因此「合约没有 payable 函数 = 收不到 ETH」的判断不成立。
- 目标合约若用 `address(this).balance` 作为内部记账（例如判断是否达到目标金额、按余额分配份额、作为价格/抵押计算的一部分），被强塞的 ETH 会让余额大于内部账本，造成检查被意外满足或份额计算错误。
- 本关卡中目标是一个空合约，要求其余额大于 0：攻击者部署 `Attack`，向其存入 ETH，再调用 `exploit(target)` 执行 `selfdestruct(target)`，余额即被强制转入。
- 注意：自毁转币本身是「原语」而非直接危害；实际影响取决于目标合约是否信任 `address(this).balance` 或对余额有其它错误假设。

## 触发条件

- 目标合约没有任何 payable 函数/receive，或 receive/fallback 会 revert，开发者因此认为它无法接收 ETH。
- 目标逻辑读取 `address(this).balance` 或依赖「余额等于账本」的假设（如 `require(address(this).balance >= targetAmount)`、按余额计算份额、用余额判断是否已充值）。
- 攻击者能部署合约并使其持有 ETH（构造函数/selfdestruct 前保持余额）。
- 目标地址为普通合约或 EOA（`selfdestruct` 对两者都可转入）。

## 利用步骤

1. 部署攻击合约，提供 `receive()` 以便注入 ETH，并提供 `exploit(address payable target)` 调用 `selfdestruct(target)`。
2. 向攻击合约转入少量 ETH（直接转账或构造时带 value）。
3. 调用 `exploit(目标地址)`：攻击合约自毁，余额全部记入目标地址。
4. 查询目标地址余额（如 `web3.eth.getBalance(target)`），确认已大于 0 / 达到目标逻辑期望的值。
5. 真实场景中进一步触发依赖余额的检查或计算，观察逻辑被绕过或份额被扭曲。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

contract Attack {
    uint256 b;
    event log(uint256);

    constructor() public payable {
        b = msg.value;
    }

    receive() external payable {
        b += msg.value;
        emit log(b);
    }

    function exploit(address payable _target) public {
        selfdestruct(_target); // 无视目标 receive/fallback，强制转入余额
    }
}
```

原文流程：部署 `Attack` 后通过 MetaMask 向其存入 ETH，再调用 `exploit(关卡地址)`，`selfdestruct` 把 ETH 强制打到目标合约，关卡余额大于 0 即通过。原文特别指出 `exploit`/构造函数需要 `payable` 才能让攻击合约持有 ETH。

## 变体与关联

- 变体：`selfdestruct` 已在新版 EVM（Cancun 之后）中语义变化，仅删除代码不再自动转出余额（EIP-6780），在旧链/旧分叉或私有链上仍可用；强塞 ETH 还可以通过「合约创建时附带 value 到预计算地址（CREATE2/CREATE 地址碰撞）」「区块奖励/coinbase 转账」等路径实现。
- 变体：目标依赖 `address(this).balance` 计算 share price、奖励分配或保证金，强塞余额可稀释/抬高单价，配合闪电贷放大。
- 关联：[[blockchain-solidity-create-address-precompute-public-selfdestruct]]（用 selfdestruct 找回并销毁丢失合约取余额，另一类用法）；[[blockchain-solidity-buy-nft-loop-msgvalue-not-consumed-balance-based-mint]]（余额相关记账缺陷）。
- 防御侧思路：不要用 `address(this).balance` 当内部账本；必须使用独立的 accounting 变量（totalDeposited 等）并校验 `msg.value`。

## 检测与防御

- 审计：搜索所有 `address(this).balance`、`this.balance` 的使用；任何「余额等于内部账本」的假设都应视为可被强塞 ETH 破坏。
- 设计：使用独立的状态变量记录应收/已收金额；对外部强制转入的 ETH 不参与定价与分配，或提供 `sweep` 时忽略异常余额。
- 测试：部署目标合约后，用 selfdestruct 强塞 ETH，断言所有依赖余额的检查与计算结果不变。
- 监控：合约余额出现无法对应任何入账事件的增长（无 Deposit 事件、无 payable 调用），可能是被强塞 ETH。
