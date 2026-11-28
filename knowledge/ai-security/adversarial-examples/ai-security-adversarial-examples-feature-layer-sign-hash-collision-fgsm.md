---
id: ai-security-adversarial-examples-feature-layer-sign-hash-collision-fgsm
title: 特征层符号哈希碰撞对抗样本：FGSM 迭代 + ReLU(target_nsgn·adv_out) 损失 + L1/MSE 约束与硬 mask 稀疏化，满足 L0/L2 阈值
type: scenario
domain: ai-security
path: ai-security/adversarial-examples
technique: feature-layer-sign-hash-collision-fgsm
aliases:
- N1CTF2021 Collision
- FGSM 哈希碰撞
- 特征层 hash 碰撞
- 中间层符号 hash
- L0 L2 约束对抗样本
- hard mask 稀疏化
- 对抗样本 CTF
tags:
- ai-security
- adversarial-examples
- fgsm
- hash-collision
- feature-layer
- l0-l2
- pytorch
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V824
  verified_at: '2026-11-15T17:54:06+08:00'
  notes: 已对照原文与10图核对：img01 FGSM 公式、img02 对抗训练正则公式、img03 熊猫→长臂猿、img04 sign 函数、img05 LeNet 结构、img06 准确率-ε、img07 对抗样本网格、img08 源图 4、img09 本机运行、img10 target_nsgn 张量。卡片哈希定义（>0→1）、fc1 128 维特征、target_nsgn=-sign(target_out)、ΣReLU(target_nsgn·adv_out) 损失、L1/MSE、L0_THRES=54.1/L2_THRES=6.45、mask θ=clip(0.02+0.04*itercnt,0.02,0.4)、adv-grad*lr+clamp、目标/源哈希值、PoW 均与原文一致；TJUCTF 变体的 0.36 为数据集给 7 的标签值（原 exp 用 tmpans 取数据集标签），卡片标注为简化变体且语义一致。原文为 CTF/模型环境，未设 affected_versions。dedup：与已验证的单步 FGSM、PGD+SSIM、top-k Adam、通用补丁卡机制不同，新增成立。未复跑 exp。
---

## 一句话结论

N1CTF2021 Collision 这类题目要求提交的 28×28 图像在模型中间层输出的"符号哈希"等于给定目标值，且与原图 L0/L2 距离受限；可以把它转成逐位符号一致优化：用 FGSM/梯度下降最小化 `λ·L1(adv, src) + ΣReLU(target_nsgn ⊙ adv_out)`，其中 `target_nsgn = -sign(target_out)`，推到哈希相等后再用随迭代放大的硬 mask 把低差异像素复位为原图，压低 L0/L2，最终得到既碰撞又满足范数约束的对抗样本。

## 原理

- **题目哈希的定义**：`hex_hash` 把模型中间层（N1CTF 为 `fc1` 的 128 维输出）每个元素按 `>0` 记 1、否则记 0，拼成二进制串转 hex。要求攻击图像的哈希等于目标哈希（如 `0x1046822029745355ca048937f624fb87`，原图为 MNIST 的 `4` 时哈希 `0x91460a702d62d166a9942cb7fc10d7a2`），即**逐位符号完全相同**。
- **符号损失为什么有效**：令 `target_nsgn = -sign(target_out)`（目标为正的位取 -1，为负的位取 +1）。对攻击输出 `adv_out` 计算 `Σ ReLU(target_nsgn * adv_out)`：某一位与目标同号（同为负或同为正）时乘积为负，ReLU 为 0；符号相反时乘积为正，产生损失。因此损失为 0 当且仅当所有位符号与目标一致（哈希相等）。对输入求梯度并下降，就是把 `adv_out` 往目标符号区域推。
- **FGSM/梯度下降**：`adv = adv - adv.grad * lr; adv = clamp(adv, 0, 1)`。这正是 FGSM 的连续/迭代形式（沿损失下降方向走，而非单步 sign），因为需要逐位翻转很多位、单步 ε·sign 不够。
- **范数约束**：题目限制 `||adv-src||_0 ≤ 54.1` 与 `||adv-src||_2 ≤ 6.45`（L0 用浮点阈值）。优化时加 `L1(adv, src)*RATIO` 约束改动幅度（L1 与 L0 稀疏性相关），并记录 MSE/L2；但全图梯度会让大量像素发生微小变化，硬 L0 很难过。
- **硬 mask 稀疏化**：在哈希已经相等的迭代里，把 `|adv-src| < θ` 的像素直接替换为原图像素，`θ = clip(0.02 + 0.04*itercnt, 0.02, 0.4)` 随命中次数增长。这样保留少量"大改动、对符号翻转有效"的像素，把大量无意义的微扰清零，逐步把 L0/L2 压到阈值内；同时每次 mask 后仍校验哈希，必要时继续迭代修正。
- **为什么成立**：神经网络对输入连续可微，中间层输出的符号模式可以被输入梯度直接操纵；而 L0/L2 与符号约束并不冲突——少数像素的足够大扰动即可翻转多位符号，mask 恰好把"有效扰动"与"微小噪声"分开。
- **简化变体（TJUCTF 简单的FGSM）**：二分类 LeNet 输出 sigmoid（`<0.5` 判 4，否则 7），用 `L1(adv,src) + MSE(model(adv), target_value)` 迭代把输出拉到目标侧（例如 0.36 使其判 7），约束 L1<12、L2<1；同一"梯度下降 + 范数惩罚"范式，只是把符号哈希换成目标输出值。

## 触发条件

- 白盒可求梯度：题目给出模型权重（如 `convNet.pt`、`target.pt`）或可微 API。
- 判定条件是模型输出/中间层的符号或阈值（哈希、二分类阈值），输入为连续像素并允许 Lp 范数内的扰动。
- 有干净的原图 `src` 与目标哈希/目标输出值。
- 若远程校验还有 PoW（sha256 前缀），需在提交前完成。

## 利用步骤

1. 加载模型并 `eval()`，读入原图 `src` 与目标图 `target_image`，计算 `target_out = model(target_image)`、`target_nsgn = -torch.sign(target_out)`。
2. `adv = Variable(src.clone(), requires_grad=True)`；准备 `nn.L1Loss()`（约束 L0 方向）与 `nn.MSELoss()`（约束 L2）。
3. 每轮前向 `adv_out = model(adv)`，计算 `loss = L1(adv,src)*RATIO + ΣReLU(target_nsgn*adv_out)`，反向传播后 `adv = (adv - adv.grad*lr).clamp(0,1)`。
4. 每次迭代检查 `hash(adv_out) == hash(target_out)` 且 L0/L2 是否达标；达标即保存对抗样本。
5. 若哈希已相等但 L0 偏大，对低差异像素做硬 mask 复位（阈值随命中次数增大），再继续迭代修正哈希，重复直到两项范数都过阈值。
6. 提交前按题目校验函数（`hash_buf`）本地复算哈希与范数，避免远程才失败。

## PoC

```python
import torch, torch.nn as nn, torch.nn.functional as F
from torch.autograd import Variable
import numpy as np

model = load_model("./model/convNet.pt")          # 题目提供的白盒模型
target_image = torch.FloatTensor(np.load("mnist.npz")['test_images'][8583]).reshape(1,1,28,28)
image = torch.FloatTensor(np.load("mnist.npz")['test_images'][22]).reshape(1,1,28,28)
target_out = model(target_image).detach()
target_nsgn = -torch.sign(target_out).detach()     # 目标符号取反

adv = Variable(image, requires_grad=True)
loss_f, loss_l2 = nn.L1Loss(), nn.MSELoss()
lr, RATIO, best = 0.1, 10, 10**9
it = 0
for i in range(10000):
    adv_out = model(adv)
    loss = loss_f(adv, image) * RATIO + torch.sum(F.relu(target_nsgn * adv_out))
    loss.backward()
    adv.requires_grad = False

    # 哈希相等后：硬 mask 把差异小于 theta 的像素复位为原图，压 L0/L2
    if hex_hash(adv_out) == hex_hash(target_out):
        it += 1
        theta = np.clip(0.02 + 0.04 * it, 0.02, 0.4)
        mask = (torch.abs(adv - image) < theta).type(torch.FloatTensor)
        adv = adv * (1 - mask) + image * mask

    adv = adv - adv.grad * lr
    adv = adv.clamp(0, 1)
    adv.requires_grad = True
    # 达标即提交：needs hash == target hash and L0 <= 54.1 and L2 <= 6.45
```

```python
# 简化变体（TJUCTF 二分类）：把输出拉到目标值侧
for i in range(1000):
    y = mymodal(adv)
    loss = loss_f(adv, image) * 1.0 + loss_l2(y, torch.tensor([[0.36]]))  # 目标判为 7
    loss.backward()
    adv = (adv - adv.grad * 0.1).clamp(0, 1)
    adv.requires_grad = True
```

## 变体与关联

- 标准单步 FGSM（L∞、无目标、`ε·sign(∇xL)`）见 [[ai-security-adversarial-examples-fgsm-untargeted-sign-gradient]]；本卡是"多步 + 自定义符号哈希损失 + L0/L2 约束"的 CTF 变体。
- 迭代/目标化、带相似度预算的对抗样本见 [[ai-security-adversarial-examples-pgd-targeted-ssim-budget]]；稀疏像素扰动（top-k mask + Adam）见 [[ai-security-adversarial-examples-topk-pixel-mask-adam]]。
- 通用图像对抗补丁/通用扰动见 [[ai-security-adversarial-examples-universal-patch-resnet-adam]]。
- 防御侧对抗训练见 [[ai-security-data-poisoning-pgd-adversarial-training-defense]]。

## 检测与防御

- 对攻击面：限制模型梯度/权重外泄（不允许白盒访问、API 不返回 logits/特征层），可显著提高哈希碰撞与定向攻击成本。
- 对防御：对抗训练、输入预处理（压缩/量化/随机化）、特征层输出扰动或量化以破坏符号可操纵性；监测同一来源大量相似图像查询（攻击迭代特征）。
- 对 CTF：题目只需模型权重保密即可阻止白盒梯度法，但黑盒迁移近似仍可能成功；范数阈值与哈希位数越低越易被碰撞，设计时需评估。
