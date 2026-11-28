---
id: code-analysis-reverse-obfuscation-dean-edwards-packer-nested-eval-unwrap
title: Dean Edwards packer 多层 eval 嵌套解包：剥离压弹窗函数后本地逐层还原 key
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: dean-edwards-packer-nested-eval-unwrap
aliases:
- JS packer 解包
- eval(function(p,a,c,k,e,r))
- Dean Edwards packer
- 多层 eval 脱壳
- 前端弹窗禁用绕过
- JS 混淆还原
tags:
- obfuscation
- javascript
- deobfuscation
- eval
- packer
- unpacking
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V773
  verified_at: '2026-11-14T17:39:17+08:00'
  notes: 已对照原文关卡4核对：eval(function(p,a,c,k,e,r){...}) 多层 packer 结构、删除压制弹窗函数后改输出/逐层解包、明文循环拼接取前14位得到 slakfjteslkjsd 的流程均与原文一致；原文 payload 中可见多层同构 packer，卡内描述准确。库内无 Dean Edwards packer 同类卡（javascript-obfuscator/PHP eval 壳均不同链），dedup 成立；dup-scan 无本篇 pair。未执行样本。
---

## 一句话结论

页面把 key 藏在多层 `eval(function(p,a,c,k,e,r){...})`（Dean Edwards packer）里，并预先重定义/包裹弹窗函数让结果不可见；把脚本复制到本地，删掉压制 alert 的外层函数、把最外层 `eval` 改为输出，逐层执行即可还原字典替换后的明文 JS 并算出 key。

## 原理

- **packer 结构**：典型特征为 `eval(function(p,a,c,k,e,r){...}('压缩串',62,98,'字典|...'.split('|'),0,{}))`。它把原始代码中的字符串按字典下标替换成 `0`、`1`、`a`、`b` 等短标记，执行时通过 `e()` / `r[]` 映射还原，`p.replace(...)` 把标记替换回原字符串，最后交给 `eval`。
- **多层嵌套**：压缩串本身又是一层同构 packer，外层的 `eval` 执行后得到下一层，重复若干次才出现业务代码；因此静态阅读时看到的是大量 `1e`、`1f`、`1q` 之类的十六进制式标记，可读性极差。
- **输出被压制**：页面在脚本前定义了同名/包裹函数（或覆盖 `alert`、`window.open` 等），使解包结果不弹窗；直接在原页面观察不到 key，需要把代码剥离出来在本地运行。
- **本地还原**：把最外层 `eval(...)` 换成 `console.log(...)`/`document.write(...)`（或 Node 的 `new Function(code)` 后打印），即可看到下一层；对每层重复，最后一层是明文 JS（本例为拼接字符串的循环），计算后输出前 14 个字符即 key。

## 触发条件

- 前端存在需要还原的敏感逻辑（key/校验/加密函数），且使用了 eval 型 packer 混淆。
- 代码不依赖服务端会话即可执行（或依赖项可在本地补齐）。
- 多层嵌套的特征串（`p,a,c,k,e,r` 与 `split('|')`）可被识别。

## 利用步骤

1. 在页面「查看源代码」，定位并完整复制含 `eval(function(p,a,c,k,e,r)` 的脚本块。
2. 识别并删除最外层压制弹窗/禁用函数（通常是最前面几个函数定义与对 `alert` 的赋值）。
3. 把最外层 `eval` 改成 `console.log`（浏览器控制台）或 `document.write`（写入本地 HTML），保存为本地文件后在隔离环境打开。
4. 读取输出：若仍是 `eval(function(p,a,c,k,e,r)` 结构，重复步骤 3，逐层解开。
5. 得到明文业务 JS 后，按代码逻辑计算结果（如拼接变量、substr 取前 N 位），得到 key。
6. 若层数多，可写脚本循环：抽取 `eval(` 内的参数串，替换为返回值后再解析，避免手工重复。

## PoC

```javascript
// 原始（示意，外层）
eval(function(p,a,c,k,e,r){ /* packer 实现 */ }('...',62,98,'...'.split('|'),0,{}));

// 本地解包：把最外层 eval 改为打印，去掉前面的反弹窗函数
console.log(function(p,a,c,k,e,r){ /* packer 实现 */ }('...',62,98,'...'.split('|'),0,{}));
```

解开多层后得到的明文逻辑示意：

```javascript
var a = "..."; var b = "..."; var c = "";
for (var i = 0; i < n; i++) { c += a + b; }
// key 为 c 的前 14 个字符
```

原文实测逐层剥离后得到 `slakfjteslkjsd` 形式的 14 位 key。

## 变体与关联

- 变体：`eval` 换成 `new Function`、`setTimeout(string)`、`document.write(<script>)` 等动态执行点；解包方式相同。
- 变体：packer 之外还有 `javascript-obfuscator` 字符串数组/控制流平坦化、`JSJiami`、`JScript.Encode` 等混淆；识别特征与还原路线不同。
- 关联：[[code-analysis-reverse-obfuscation-javascript-obfuscator-v530-string-array-extraction]]、[[code-analysis-reverse-obfuscation-jsjiami-v6-string-array-switch-order-extraction]]、[[code-analysis-reverse-obfuscation-jse-dropper-jscriptencode-unicode-dynamic-charcode-regex]]。
- 安全注意：样本可能是恶意代码，本地执行需在隔离环境（虚拟机、断网、禁用高危 API），不要在生产机或带凭据的浏览器中运行。

## 检测与防御

- 检测：前端源码出现 `eval(function(p,a,c,k,e,r)`、`split('|')`、大字典串与多层嵌套的动态执行；CSP 禁止 `unsafe-eval` 可直接让此类壳失效。
- 防御：不要把 key/校验逻辑放在前端，敏感逻辑与密钥下沉到服务端；混淆只能增加阅读成本，不构成安全边界。
- 防御：启用严格 CSP（无 `unsafe-eval`/`unsafe-inline`），并对第三方脚本做完整性校验（SRI）。
