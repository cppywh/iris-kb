---
id: blockchain-solidity-blockhash-prev-block-randomness-predict
title: blockhash(block.number-1) 当随机数可同交易预测：攻击合约先算好硬币正反面再调 flip，连胜 10 次
type: scenario
domain: blockchain
path: blockchain/solidity
technique: blockhash-predictable-randomness
aliases:
- Ethernaut CoinFlip
- blockhash 随机数预测
- 链上伪随机
- 同区块攻击合约
- FACTOR 2^255
tags:
- blockchain
- solidity
- evm
- ethernaut
- randomness
- blockhash
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V836
  verified_at: '2026-11-16T00:02:37+08:00'
  notes: 已对照原文逐项核对（合约代码、触发条件、PoC 与关卡目标一致）；未在真实链上复现，PoC 为原文控制台操作的等价攻击合约版
---

## 一句话结论

合约用 `blockhash(block.number - 1)` 除以常量 `FACTOR`（约 2^255）的结果判断硬币正反面，而前一区块哈希在交易执行时已经确定、对攻击合约完全可见：攻击合约在同一笔交易里先算出同样的结果再调用 `flip(side)`，每次都能猜中，连续 10 次即可通关；真实场景中这类伪随机数可被用来操纵抽奖、游戏与分配逻辑。

## 原理

- `flip(bool _guess)` 内部计算 `blockValue = uint256(blockhash(block.number - 1))`，再用 `coinFlip = blockValue / FACTOR` 得到 0 或 1；`FACTOR = 2^255`，所以结果等价于取哈希最高位，约 50% 概率为 1。
- `blockhash` 只对最近 256 个区块可查，且对「当前区块」返回 0；因此代码取前一区块哈希。但当前交易打包时，前一区块已经出块，其哈希对所有人（包括交易内的合约）都是确定值。
- 攻击合约在 `exp()` 中复制同一套计算逻辑，先得到 `side`，再调用目标 `flip(side)`。两次计算发生在同一笔交易、同一区块上下文中，`block.number` 与 `blockhash(block.number-1)` 完全相同，所以「预测」必然等于目标的判定结果。
- 目标合约的 `lastHash == blockValue` 检查只防止同一区块内重复调用，不影响跨交易攻击：每笔攻击交易处于新块，blockValue 变化，但攻击合约每次都在同一个块内同步计算。
- 用手工方式攻击不可行：EOA 无法保证自己的交易与计算所在区块一致；必须在同一笔交易内完成「读取-计算-调用」，这正是攻击合约的作用。
- 根本问题：EVM 上没有链上原生随机性；区块哈希、时间戳、区块号等对所有交易参与者可见且可预判，不能作为不可预测的随机源。

## 触发条件

- 合约用 `blockhash`、`block.number`、`block.timestamp`、`block.difficulty` 等链上公开量生成随机数或判定结果。
- 判定所需数据在当前交易执行时已确定（尤其是前一区块哈希）。
- 攻击者能在同一笔交易内先读取/计算该值再调用目标函数（部署攻击合约即可）。
- 目标逻辑的奖励/状态变更由该伪随机结果决定（本例需连续猜中 10 次）。

## 利用步骤

1. 部署攻击合约，保存目标合约地址与与目标一致的 `FACTOR` 常量。
2. 在攻击函数中按目标相同公式计算 `blockValue = uint256(blockhash(block.number - 1))`、`coinFlip = blockValue / FACTOR`、`side = coinFlip == 1`。
3. 在同一函数内调用 `target.flip(side)`；由于同一交易同一区块，计算结果与目标内部一致。
4. 重复执行攻击函数 10 次（每次一笔新交易），`consecutiveWins` 递增到 10，关卡通过。
5. 真实场景中把「猜对」替换为抽奖/开奖/份额分配等，即可稳定获利或操纵结果。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

interface ICoinFlip {
    function flip(bool _guess) external returns (bool);
}

contract Attack {
    uint256 constant FACTOR = 57896044618658097711785492504343953926634992332820282019728792003956564819968; // 2^255
    ICoinFlip target;

    constructor(address _target) public {
        target = ICoinFlip(_target);
    }

    function exp() public returns (bool) {
        uint256 blockValue = uint256(blockhash(block.number - 1));
        uint256 coinFlip = blockValue / FACTOR;
        bool side = coinFlip == 1;
        return target.flip(side); // 同交易内同步预测，必中
    }
}
```

原文在 Remix + MetaMask（Rinkeby 测试网）部署后连续点击 10 次 `exp()` 通关。

## 变体与关联

- 变体：用 `block.timestamp % n`、`block.difficulty`、`block.coinbase` 等可预判量做随机源，攻击方式类似；时间戳还能被矿工在小范围内调整。
- 变体：使用 `keccak256(block.timestamp, block.difficulty)` 等组合仍不增加不可预测性，因为输入全公开。
- 变体：链下 RNG 由服务端签名下发但未绑定用户/未防重放，攻击者收集或重放签名。
- 关联：[[blockchain-solidity-evm-guess-honeypot-detection]]（猜谜类合约的结果操纵与蜜罐识别）；密码学随机数预测见 crypto/prng 目录下的 MT19937 等卡片，但本卡针对 EVM 链上上下文。
- 正确方案：Chainlink VRF 等可验证随机函数，或 commit-reveal（提交哈希 + 延迟揭示）并配合惩罚机制。

## 检测与防御

- 审计：搜索 `blockhash`、`block.timestamp`、`block.difficulty`、`block.number` 参与取模、比较、哈希的随机判定逻辑；这些值都不能提供不可预测性。
- 设计：需要公平随机时使用 Chainlink VRF 或 commit-reveal；不要用区块字段直接决定资产归属。
- 防御：即使使用 VRF，也要在回调中校验请求者与 requestId，防止重放/伪造。
- 监控：同一地址对开奖类函数的连续调用且成功率异常高、同一区块内出现「计算+调用」的合约交易，可作为攻击特征。
