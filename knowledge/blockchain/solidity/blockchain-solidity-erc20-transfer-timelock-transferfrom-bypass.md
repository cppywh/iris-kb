---
id: blockchain-solidity-erc20-transfer-timelock-transferfrom-bypass
title: ERC20 时间锁只加在 transfer：approve 自我授权后走未加锁的 transferFrom，绕过 player 持仓锁仓
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-transfer-timelock-transferfrom-bypass
aliases:
- Naught Coin
- transfer 锁仓绕过
- transferFrom 绕过时间锁
- ERC20 双转账入口
- lockTokens 绕过
- Ethernaut 15
tags:
- solidity
- erc20
- timelock
- transferfrom
- access-control
- ctf
- ethernaut
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:45:29+08:00'
  notes: 已对照原文与18图核对：lockTokens 仅修饰 player 的 transfer（require(now>timeLock)），transferFrom 为 ERC20 基类未加锁；原文步骤 approve(player,totalvalue) + transferFrom(player,secondaddr,totalvalue)，totalvalue=1000000000000000000000000（10^6*10^18）与卡片一致；OpenZeppelin v3.2.0 兼容 0.6.0 的备注也已写入。pragma ^0.6.0 为题目环境，未设 affected_versions。dedup：与 transferFrom 缺 allowance/检查扣减错位下溢、public transfer 抽干、burn 后门等卡机制不同（本卡 transferFrom 实现正常，漏洞是入口覆盖不全），新增成立。未执行 PoC。
---

## 一句话结论

代币合约只在 `transfer` 上加了 `lockTokens` 修饰器（`msg.sender == player` 时要求 `now > timeLock`），但 ERC20 标准还有第二个转账入口 `transferFrom`，它继承自 `ERC20` 基类且没有被加锁；玩家先 `approve(player, 全部余额)` 给自己授权，再 `transferFrom(player, 收款地址, 全部余额)`，就绕过 10 年时间锁把锁仓代币全部转走。

## 原理

- **两个转账入口**：OpenZeppelin ERC20 的 `transfer(to,value)` 与 `transferFrom(from,to,value)` 最终都调用内部 `_transfer`，但对外是两个独立的外部函数。题目只重写了 `transfer` 并加上 `lockTokens`，`transferFrom` 保持基类实现。
- **修饰器只覆盖被重写的函数**：`lockTokens` 的逻辑是 `if (msg.sender == player) require(now > timeLock)`；它挂在 `transfer` 上，调用 `transferFrom` 时根本不执行这段检查。虽然 `transferFrom` 的 `msg.sender` 同样可以是 player，但检查不存在，条件不生效。
- **自我授权满足 allowance**：`transferFrom` 要求 `allowance[from][msg.sender] >= value`。玩家先调用 `approve(player, totalSupply)`，即 `allowance[player][player] = 全部余额`，随后 `transferFrom(player, attacker/other, totalSupply)` 通过额度检查，`_transfer` 把余额转出。
- **为什么成立**：限制写在高层业务函数而不是资产转移的唯一内部路径上，`override` 覆盖面不完整；任何继承自标准库的同类入口（transferFrom、burn、permit 衍生路径等）都可能成为旁路。原文中所有代币在构造时 mint 给 player，锁仓只防 `transfer`，攻击成本为零。
- **原文环境备注**：题目 import 的 OpenZeppelin `release-v3.2.0` ERC20 仍支持 Solidity 0.6.0；直接用最新版会因 pragma 版本不匹配而编译失败。

## 触发条件

- ERC20 合约对 `transfer`（或某一个转账函数）做了时间锁/白名单/额度限制，但 `transferFrom` 等其它标准入口未被同样限制。
- 被限制的账户（player）自己可以发起交易并调用 `approve`。
- 代币余额已在受限账户中，且合约没有在 `_beforeTokenTransfer`/`_transfer` 层面做统一检查。

## 利用步骤

1. 确认锁仓逻辑只挂在 `transfer`（`lockTokens` 修饰器），`transferFrom` 无修饰器。
2. 在控制台读取玩家余额 `totalvalue = 1000000 * 10^18`（原文 INITIAL_SUPPLY）。
3. 自我授权：`await contract.approve(player, totalvalue)`。
4. 走未加锁入口转走：`await contract.transferFrom(player, secondaddr, totalvalue)`，`secondaddr` 为任意另一个账户。
5. 查询余额确认 player 已清零、secondaddr 拿到全部代币。

## PoC

```javascript
// Ethernaut 控制台（web3）
secondaddr = '0xCB3D2F536f533869f726F0A3eA2907CAA67DDca1'
totalvalue = '1000000000000000000000000'
// 给自己授权，满足 transferFrom 的 allowance 检查
await contract.approve(player, totalvalue)
// 未加锁的第二个转账入口
await contract.transferFrom(player, secondaddr, totalvalue)
```

```solidity
// 题目关键代码：lockTokens 只修饰 transfer
function transfer(address _to, uint256 _value) override public lockTokens returns(bool) {
    super.transfer(_to, _value);
}
modifier lockTokens() {
    if (msg.sender == player) { require(now > timeLock); _; }
    else { _; }
}
// transferFrom 来自 ERC20 基类，未被重写/加锁
```

## 变体与关联

- 同类"检查与更新对象/入口不一致"的 ERC20 漏洞：[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]、[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]；本卡不是校验写错，而是限制入口覆盖不全。
- 更一般的绕过模式：只重写一个外部函数而遗漏同语义的其它入口（mint/burn、deposit/withdraw、permit 等）；审计时应对所有转账入口列矩阵核对修饰器覆盖。
- 锁仓/归属合约的其它绕过见 [[blockchain-solidity-vesting-wallet-address-collision-allocation-overwrite]]。

## 检测与防御

- 检测/审计：枚举代币合约所有外部转账/销毁路径，确认时间锁修饰器是否覆盖 `transfer`、`transferFrom`、`burn`、`burnFrom`、`permit` 等全部入口；对比 override 列表与基类函数。
- 防御：把限制下沉到 `_beforeTokenTransfer`（OZ 4.x）或统一重写 `_transfer`，让所有入口共享同一检查；或使用独立锁仓合约托管代币，不在业务代币上做时间锁；升级到 0.8+ 并加 SafeMath/溢出检查只解决算术问题，不解决入口遗漏。
