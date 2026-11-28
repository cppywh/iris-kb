---
id: blockchain-solidity-transfer-underflow-balance-wrap
title: uint 余额减法下溢：transfer 的 balances[msg.sender] - _value >= 0 恒真，转出超过持有量后余额回绕成 2^256 级巨款
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-uint-underflow-transfer-balance
aliases:
- Ethernaut Token
- 整数下溢
- transfer 余额回绕
- uint256 underflow
- 20 token 转 21
tags:
- blockchain
- solidity
- evm
- ethernaut
- integer-underflow
- token
- access-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V836
  verified_at: '2026-11-16T00:02:48+08:00'
  notes: 已对照原文逐项核对（合约代码、触发条件、PoC 与关卡目标一致）；未在真实链上复现，PoC 为原文控制台操作的等价攻击合约版
---

## 一句话结论

Solidity <0.8 且未使用 SafeMath 的代币合约里，`transfer` 用 `require(balances[msg.sender] - _value >= 0)` 做余额校验——uint 减法永远不会小于 0，这个检查恒真；持有 20 枚的攻击者调用 `transfer(address, 21)`，余额从 20 减去 21 下溢为 `2^256 - 1`，凭空获得巨额代币并可转给任何地址。

## 原理

- Solidity 0.8 之前，uint256 减法不检查下溢，按模 2^256 回绕：`20 - 21 = 2^256 - 1`。
- 校验表达式 `balances[msg.sender] - _value >= 0` 在 uint 运算下恒为真（结果类型无符号，最小是 0），无法阻止余额不足；正确的检查应为 `balances[msg.sender] >= _value`。
- 随后的 `balances[msg.sender] -= _value` 直接执行减法，余额下溢成接近 2^256 的巨款；`balances[_to] += _value` 同时给接收方记账（若接收方是合约自身或攻击者控制的地址，效果都是攻击者获利）。
- 本题初始给攻击者 20 枚代币，调用 `transfer(instance, 21)` 即可：`20 - 21` 下溢，攻击者余额变为 `2^256 - 1`，远超关卡要求。
- 根因是「用算术表达式代替比较表达式」：开发者误以为 `a - b >= 0` 能表达 `a >= b`，在有符号数学里成立，在无符号模运算里不成立。

## 触发条件

- 编译器版本 <0.8.0，且该减法未使用 SafeMath（或 SafeMath 被绕过）。
- 余额检查写成 `balances[msg.sender] - _value >= 0`、`balances[msg.sender].sub(_value) >= 0` 之类恒真形式，而不是 `balances[msg.sender] >= _value`。
- 攻击者持有任意正数余额（甚至 0 余额也可尝试：`0 - _value` 同样下溢，但通常还需通过其他检查）。
- 合约允许外部调用 `transfer`，且下溢后的余额可用于转账/兑换/治理等有价场景。

## 利用步骤

1. 获取目标代币源码，确认 `transfer` 的余额校验是减法形式且编译器 <0.8、无 SafeMath。
2. 确认攻击者地址当前余额（本例 20 枚）。
3. 调用 `transfer(任何地址, 余额 + 1)`：例如 `transfer(instance, 21)`。
4. 校验 `balanceOf(attacker)` 已变为 `2^256 - 1`（或至少出现异常巨大的数）。
5. 将下溢得到的代币转入可控地址/交易所变现，或在治理、抵押等场景中使用。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0; // <0.8，无内建溢出检查

interface IToken {
    function transfer(address _to, uint256 _value) external returns (bool);
    function balanceOf(address _owner) external view returns (uint256);
}

contract Attack {
    IToken token;

    constructor(address _target) public {
        token = IToken(_target);
    }

    function exp(address anyRecipient, uint256 value) public {
        token.transfer(anyRecipient, value); // 传入 balance + 1
    }

    function getBalance(address who) public view returns (uint256) {
        return token.balanceOf(who);
    }
}
```

原文操作：初始 20 枚代币，外部调用 `transfer(instance, 21)`，`balances[msg.sender] - 21` 下溢为 `2^256 - 1`，关卡通过；也可在控制台直接发送该调用。

## 变体与关联

- 变体：`require(balances[msg.sender] - _value >= 0)` 换成 `assert`/带 SafeMath 但选错函数（如 `add` 代替 `sub`）同样失效。
- 变体：其它会计变量的减法下溢，如 allowance、份额 share、债务 debt、数组长度；ERC20 `transferFrom` 的两种下溢见 [[blockchain-solidity-transferfrom-missing-allowance-check-underflow]] 与 [[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]。
- 变体：Solidity 0.8+ 默认检查下溢，但 `unchecked { }` 块内的减法仍可下溢，审计时要单独检查。
- 关联：[[blockchain-solidity-array-length-underflow-arbitrary-storage-owner]]（下溢目标是数组长度，进而任意槽写）。

## 检测与防御

- 合约侧：升级到 Solidity >=0.8.0 或所有减法使用 SafeMath；余额检查写成 `require(balances[msg.sender] >= _value)`，不要用减法结果与 0 比较。
- 审计侧：搜索 `- _value >= 0`、`.sub(...) >= 0`、`require(... - ... >= 0)` 等恒真模式；对每处减法核对其前置比较是否等价。
- 监控侧：监控余额从正常值突变为接近 `2^256` 的地址，以及 totalSupply 与 balances 总和不一致。
- 测试：用 0 余额和「余额+1」两种金额调用 transfer，断言均 revert。
