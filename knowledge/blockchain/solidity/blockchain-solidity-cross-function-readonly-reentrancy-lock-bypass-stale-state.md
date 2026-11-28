---
id: blockchain-solidity-cross-function-readonly-reentrancy-lock-bypass-stale-state
title: 跨函数/跨合约重入：单函数 nonReentrant 锁挡不住共享状态的其他入口，只读重入在状态更新前让第三方合约读取旧参数获利
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-cross-function-cross-contract-readonly-reentrancy
aliases:
- 跨函数重入
- 跨合约重入
- 只读重入
- read-only reentrancy
- Surge 重入事件
- fallback 重入其他函数
- 单函数互斥锁绕过
tags:
- blockchain
- solidity
- reentrancy
- cross-function
- read-only-reentrancy
- defi
- fallback
- checks-effects-interactions
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V715
  verified_at: '2026-11-14T01:38:13+08:00'
  notes: 已对照原文与 2 张示意图核对：图一 Surge.sell()→Msg.sender.call()→重入 sell 被 Require(lock==false) 挡下→改重入 receive() 的跨函数路径，图二第三方合约在回调窗口读取 userBalances 旧值的只读重入路径，均与正文一致；Surge 事件时间（2021-08-17）、币安链、损失约五百万美元与原文一致。原文为概念综述+事件引用，确实无攻击合约代码/交易哈希，卡内已如实标注「无 PoC」，confidence medium 合理。未验证点：未独立复核链上交易与金额；未本机复现。
---

## 一句话结论

给单个函数加互斥锁（`require(lock == false)`）只能挡住重入同一函数：攻击合约在 `call` 转账触发的 fallback/receive 里改调同一合约中共享余额/状态的另一个函数（跨函数重入），或在状态尚未更新的窗口里让第三方合约读取旧参数（跨合约/只读重入），仍可重复获利。原文引用的 BSC Surge 代币事件即跨函数重入——`sell()` 被锁挡住，但 fallback 可以重入 `receive()`。

## 原理

- **重入窗口**：合约用 `call{value:...}` 转账时把控制权交给攻击者合约的 `receive`/`fallback`；此时被调用合约的状态尚未更新，攻击者可以再次调用目标合约。重入能否成立取决于「状态更新是否在外部调用之后」以及「哪些入口能被再次进入」。
- **单函数锁的盲区**：重入锁（modifier 里的 `require(lock == false)`）通常只包住单个函数，或者每个函数各有一把锁。攻击者在 fallback 里重入同一函数会被锁拒绝，但同一合约里读写同一余额/映射的其它函数可能没有锁或使用不同的锁，重入它们同样能在旧状态上操作。
- **跨函数重入（Surge 案例）**：`sell()` 先 `msg.sender.call()` 转账、后更新账户状态；fallback 重入 `sell()` 被 `require(lock == false)` 挡下，但攻击者可以改调 `receive()`——它与 `sell()` 共享账户余额/份额，在 `sell` 尚未扣减余额时重复触发，放大收益或重复提款。原文所述 2021-08-17 币安链 Surge 事件（闪电贷攻击，损失约五百万美元）即此路径。
- **跨合约/只读重入**：fallback 重入的对象不是原合约，而是另一个与原合约共享参数/状态的合约（如余额查询、价格查询、清算合约）。在原始调用状态未更新的窗口内，第三方合约读到旧值（旧的 `userBalances`、价格、份额），攻击者据此做出额外获利操作。
- **统一根因**：状态更新发生在外部调用之后（违反 checks-effects-interactions），或者外部调用期间允许其它合约读取中间状态（只读重入）。单函数锁只解决了「同一个函数不能被重入」，没有解决「同一份状态不能被多个入口或第三方在窗口内使用」。
- **防御方向**：先更新状态再转账；使用 pull-payment（OpenZeppelin `PullPayment`，合约托管资金、由接收方自行提取，避免直接调用攻击者合约）；用全局共享的重入锁覆盖所有共享状态入口；下游读取方在读取前检查重入锁状态或使用快照/TWAP 价格。

## 触发条件

- 目标合约使用 `call{value:...}` 转账，且状态更新在外部调用之后；
- 单函数锁只覆盖部分入口，存在与转账函数共享余额/状态的其它函数可被 fallback 重入；
- 或存在第三方合约在外部调用窗口内读取目标合约的中间状态（只读重入场景）；
- 攻击者以合约身份调用（EOA 没有 `receive`/`fallback`），且攻击合约可执行任意逻辑；
- 目标合约/协议持有可获利资金，或存在可被旧状态操纵的价格/份额/清算逻辑。

## 利用步骤

1. **审计调用顺序**：搜索所有 `call{value:...}`/`call`/`delegatecall` 调用，定位其后的 `balances`/`shares` 状态写入，确认状态更新晚于外部调用。
2. **检查锁的覆盖范围**：确认重入锁是单函数、每函数各一把还是全局共享；列出与转账函数共享状态但没有加锁的其它入口（如 `receive`、`claim`、`transfer`）。
3. **跨函数重入**：在攻击合约的 `receive`/`fallback` 中调用这些共享状态入口，利用尚未扣减的旧余额反复获利；若被单函数锁拒绝，就换另一个未加锁的入口。
4. **跨合约/只读重入**：找到在窗口内读取目标状态的第三方合约（价格/余额查询、清算模块），在 fallback 中触发其读取，利用旧值执行兑换、清算或铸造。
5. **放大与收尾**：可配合闪电贷在同一交易内放大资金并完成多轮循环；原文提到 Surge 事件为闪电贷攻击。
6. **验证**：确认余额/份额被重复计算、价格被旧值操纵或清算条件被错误满足；原文未给出具体交易哈希与完整 PoC。

## PoC

无 PoC。原文仅给出单函数/跨函数/跨合约重入的攻击路径示意图（`Surge.sell()` → `Msg.sender.call()` → 被锁挡下后改调 `Surge.receive()`；以及 fallback 中经第三方合约读取 `userBalances`）与 Surge 事件引用，未提供攻击合约代码或交易哈希；机制按公开的重入类别与 checks-effects-interactions 原理整理。

## 变体与关联

- **变体（只读重入的常见载体）**：在 `call` 回调期间调用 DEX/借贷协议的 `getReserves`、`get_virtual_price`、`userBalances` 等只读接口，第三方协议基于旧值定价或清算。
- **变体（锁的类型）**：单函数互斥锁、每函数独立锁、全局锁的覆盖范围不同；跨函数重入专门针对前两种。
- **防护对照**：pull-payment 通过托管与提取分离消除「外部调用窗口」；全局锁把共享状态入口串行化。
- **关联**：[[blockchain-solidity-reentrancy-withdraw-call-before-zero-drain]]（单函数 withdraw 重入的完整代码案例与 drain 流程，本卡补充单函数锁挡不住的跨函数/跨合约路径）、[[blockchain-defi-dex-spot-reserve-swap-drain]]（现货储备/价格读取被操纵的 DeFi 场景）。

## 检测与防御

- **代码模式**：所有外部调用（`call`/`delegatecall`/`transfer`）之后才写状态的地方都是重入候选；检查互斥锁是否覆盖全部共享状态入口，而非只包单函数。
- **审计要点**：列出「外部调用窗口内可被第三方读取的状态变量」，特别是价格、储备、份额、余额；下游协议不应无保护地信任交易中间状态。
- **防御实现**：checks-effects-interactions（先扣余额/记账再转账）；全局 `ReentrancyGuard`；pull-payment（OpenZeppelin `PullPayment`）；价格与份额使用 TWAP/快照；对只读接口增加锁状态检查或拒绝在回调中读取。
- **监控**：同一交易内对同一合约相关函数的重复调用、闪电贷后紧跟 swap/withdraw/claim 的组合、异常清算；链上监控可对重入调用栈与闪电贷资金流告警。
