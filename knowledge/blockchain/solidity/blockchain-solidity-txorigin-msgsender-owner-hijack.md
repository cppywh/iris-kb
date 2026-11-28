---
id: blockchain-solidity-txorigin-msgsender-owner-hijack
title: tx.origin 与 msg.sender 判定被反转：经中间攻击合约调用 changeOwner，目标把 owner 改成攻击者
type: scenario
domain: blockchain
path: blockchain/solidity
technique: tx-origin-msg-sender-auth-confusion
aliases:
- Ethernaut Telephone
- tx.origin 鉴权绕过
- msg.sender 与 tx.origin 区别
- 中间合约换 owner
- tx.origin 钓鱼
tags:
- blockchain
- solidity
- evm
- ethernaut
- access-control
- tx-origin
- msg-sender
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-16'
verification:
  verified_by: verifier-V836
  verified_at: '2026-11-16T00:02:39+08:00'
  notes: 已对照原文逐项核对（合约代码、触发条件、PoC 与关卡目标一致）；未在真实链上复现，PoC 为原文控制台操作的等价攻击合约版
---

## 一句话结论

目标合约在 `changeOwner` 中用 `tx.origin != msg.sender` 作为「是否允许改 owner」的判定：EOA 直接调用时两者相等、条件不成立，但只要攻击者部署一个中间合约代为调用，`tx.origin` 仍是攻击者 EOA 而 `msg.sender` 变成中间合约，条件成立，owner 被改成攻击者指定的地址。

## 原理

- 调用上下文的语义：对目标合约而言，`msg.sender` 是「直接调用它的地址」，`tx.origin` 是「最初发起整笔交易的外部账户」。调用链 A(EOA) → B(合约) → C(目标) 中，C 看到的 `msg.sender = B`、`tx.origin = A`。
- `Telephone.changeOwner(address _owner)` 的逻辑是 `if (tx.origin != msg.sender) { owner = _owner; }`，且 `_owner` 完全由调用者指定。作者本意可能是想限制「只有直接调用者不是交易发起者时才允许」之类的场景，但实际效果是：任何经过合约的调用都能通过，并且可以把 owner 写成任意地址。
- 攻击者部署 `exploit` 合约，在 `exp()` 中调用 `t.changeOwner(myaddr)`：交易由攻击者 EOA 发起，目标合约看到 `tx.origin = 攻击者`、`msg.sender = exploit 合约`，两者不等，进入 if 分支，owner 被写成 `myaddr`（攻击者地址）。
- 该检查不是身份认证：`tx.origin` 永远是最外层 EOA，与「当前调用者是否可信」无关；任何中间合约（恶意合约、被钓鱼的正常 dApp）都会让两者不同。
- 真实世界更常见的是反面写法 `require(tx.origin == owner)` / `require(tx.origin == msg.sender)` 做 EOA 限制：攻击者诱导受害者 EOA 调用恶意合约，再由恶意合约调用目标，此时 `tx.origin` 仍是受害者，检查被绕过。

## 触发条件

- 合约使用 `tx.origin` 参与权限判断（无论与 `msg.sender` 比较还是与 owner 比较）。
- 判定后的写入/转账可被攻击者利用（本例直接写 owner；真实场景可能是转账、白名单、投票等）。
- 攻击者能部署中间合约并让交易从自己（或受害者）的 EOA 发起。
- 目标信任 `_owner` 等由调用者传入的参数，未额外校验。

## 利用步骤

1. 确认目标 `changeOwner` 的条件依赖 `tx.origin` 与 `msg.sender` 的差异。
2. 部署攻击合约，构造函数或 setter 保存目标地址与攻击者地址。
3. 在攻击函数中调用 `target.changeOwner(attacker)`，使目标看到 `msg.sender = 攻击合约`、`tx.origin = 攻击者 EOA`。
4. 读取 `owner()` 确认已变为攻击者。
5. 用 owner 权限调用提款/改参数等函数完成最终获利。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

interface ITelephone {
    function changeOwner(address _owner) external;
}

contract Attack {
    ITelephone target;

    constructor(address _target) public {
        target = ITelephone(_target);
    }

    function exp(address attacker) public {
        // msg.sender = 本合约，tx.origin = 发起交易的 EOA，两者不等
        target.changeOwner(attacker);
    }
}
```

原文攻击合约通过 `setInstance(address _targetAddr, address _myaddr)` 保存参数后调用 `exp()`，owner 变为攻击者地址，关卡通过。也可直接使用任意多签/代理合约代发这一调用。

## 变体与关联

- 变体：`require(tx.origin == owner)` 的钓鱼利用——受害者被诱导调用攻击者合约，攻击者合约再调用目标，`tx.origin` 仍是受害者，攻击者借此通过 owner 校验并执行敏感操作。
- 变体：`require(tx.origin == msg.sender)` 禁止合约交互的「反女巫」检查，可被中间合约绕过（与 [[blockchain-solidity-gatekeeper-one-txorigin-gasleft-typecheck-bypass]] 的 gateOne 相同）。
- 变体：`extcodesize` 等「是否合约」检查在构造期失效，可绕过合约禁止规则，见 [[blockchain-solidity-extcodesize-constructor-iscontract-bypass]]。
- 关联：[[blockchain-solidity-public-transfer-msgsender-contract-balance-drain]]（嵌套调用中 `msg.sender` 身份切换的另一种后果）。

## 检测与防御

- 审计：全仓库搜索 `tx.origin`，凡参与 `require`/`if` 的权限、身份、EOA 判定都列为可疑；确认是否存在中间合约路径可改变 `msg.sender`。
- 防御：授权一律使用 `msg.sender` + 显式白名单/角色（AccessControl）或 EIP-712 签名；不要用 `tx.origin` 做认证，也不要用它区分 EOA 与合约。
- 测试：从合约中调用所有带 `tx.origin` 检查的函数，断言权限判断与直接 EOA 调用一致。
- 监控：owner 变更事件由非预期地址触发、短时间出现「攻击合约 → 目标」的批量调用。
