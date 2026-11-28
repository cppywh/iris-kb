---
id: code-analysis-reverse-obfuscation-js-ast-control-flow-flattening-restore
title: Babel AST 还原 JS while-switch 控制流平坦化：按分发数组顺序拼接 case 语句
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: js-ast-control-flow-flattening-restore
aliases:
- JS 控制流平坦化还原
- while switch 平坦化
- 分发器数组还原
- Babel 去平坦化
- javascript 混淆控制流还原
tags:
- javascript
- deobfuscation
- ast
- babel
- control-flow
- obfuscation
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V823
  verified_at: '2026-11-15T17:39:33+08:00'
  notes: 已对照原文全文与 13 张图（含 2 个 GIF 抽帧）核对：原文 AST 处理控制流平坦化核心脚本的结构判断（WhileStatement→SwitchStatement、array[index++]）、evaluate 分发数组 '4|3|8|5|4|0|2|3'、case_map 建映射、按序 concat、default 追加、replaceWithMultiple+scope.crawl 与卡片 PoC 一致；输出顺序 case4/3/8/5/4/0/2/3/default 与原文一致；AST Explorer 截图（图03/04）与平坦化流程图（图01/02）相符。未验证点：卡片 PoC 未在本地用 Babel 实跑（原文为作者的 Babel 1.7.15.3 AST Explorer 环境）；GIF 06（定时 debugger）与 08（scope 检测）抽帧仅见调试器暂停/空白画面，非读取失败，作者已在 notes 说明；frontmatter 无 sources/source_url；分析技术类不适用 affected_versions。dedup 候选（字符串数组清理、jsjiami switch 顺序抠取、Python/LLVM 平坦化）均非同链，判断成立。
---

## 一句话结论

对 `var arr='4|3|8|5|...'.split('|'),index=0; while(true){switch(arr[index++]){case '0': ...; continue; ...}}` 形式的 JS 控制流平坦化，用 Babel 解析并匹配 `WhileStatement → SwitchStatement`（判别式为 `arr[index++]`、分发数组可在作用域中静态求值），按分发数组顺序把各 case 语句拼接起来替换整个 while，即可还原原始线性执行流程。

## 原理

- 控制流平坦化把原本线性执行的基本块打散成 `case`，再由一个分发器按静态数组（如 `'4|3|8|5|4|0|2|3'.split('|')`）决定执行顺序。语义上等价于“按数组顺序执行对应 case 的语句”，所以只要恢复该顺序即可还原。
- AST 还原的关键步骤：
  1. 结构校验：`while` 的 body 第一条是 `SwitchStatement`；判别式是 `MemberExpression`（如 `array[index++]`）且 property 是 `UpdateExpression`，避免误伤普通 `while/switch`。
  2. 取顺序：通过 `path.scope.getBinding(discriminant.object.name)` 找到变量声明，对初始化表达式执行 `binding.path.get('init').evaluate()`，得到 `['4','3','8',...]`。
  3. 建映射：遍历所有 case，`case_map[test.value] = consequent`（丢弃 `continue`）；`default` 单独保存。
  4. 按顺序拼接：按数组元素依次 `concat(case_map[i])`，最后追加 `default` 语句。
  5. 替换节点：`path.replaceWithMultiple(tmp_array)` 后用 `path.scope.crawl()` 手动更新作用域，避免后续遍历拿到过期绑定。
- 还原后输出是线性语句序列，顺序与原始代码一致；页面行为可用来验证语义是否保持。
- 该手法适用于 `while...switch...case` 平坦化；`while...if...elseif` 形式的还原难度更高（分发条件可能被优化成位运算比较），需要另行识别状态变量与比较逻辑。

## 触发条件

- 目标 JS 使用 while-switch 形式控制流平坦化，且分发数组是静态可求值的字面量/字符串 `split` 结果。
- 各 case 体是独立语句序列，主要依赖 `var` 提升与闭包，而不是跨 case 共享的复杂作用域。
- 分析环境具备 Node.js 与 Babel（`@babel/parser`、`@babel/traverse`、`@babel/generator`、`@babel/types`）。
- 样本未启用会在格式化后触发的 self-defending 陷阱；如有，先按 [[code-analysis-reverse-obfuscation-javascript-obfuscator-self-defending-format-trap]] 处理（AST 解析本身不触发格式化，但人工美化有风险）。

## 利用步骤

1. 格式化/解析样本，搜索 `while (true)` 内嵌 `switch`、以及 `split('|')` 形式的分发数组。
2. 用 AST Explorer 或本地 Babel 解析，确认 `WhileStatement` 的结构符合上述特征。
3. 运行还原脚本（见 PoC），输出非平坦化代码。
4. 对照原始脚本的执行结果/浏览器行为做差异验证，再继续后续字符串数组还原、加密函数抠取等分析。

## PoC

```javascript
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const generate = require('@babel/generator').default;
const types = require('@babel/types');

let ast = parser.parse(jscode);
traverse(ast, {
  WhileStatement(path) {
    const switchStmt = path.node.body.body[0];
    if (!types.isSwitchStatement(switchStmt)) return;
    const { discriminant, cases } = switchStmt;
    // 只处理 array[index++] 形式的分发器
    if (!types.isMemberExpression(discriminant) || !types.isUpdateExpression(discriminant.property)) return;
    const binding = path.scope.getBinding(discriminant.object.name);
    if (!binding) return;
    const { confident, value } = binding.path.get('init').evaluate();
    if (!confident) return;

    const caseMap = {};
    for (const c of cases) {
      const key = c.test ? c.test.value : 'default';
      caseMap[key] = c.consequent.filter((n) => !types.isContinueStatement(n));
    }
    let out = [];
    for (const k of value) out = out.concat(caseMap[k] || []);
    if (caseMap.default) out = out.concat(caseMap.default);

    path.replaceWithMultiple(out);
    path.scope.crawl();
  }
});
console.log(generate(ast).code);
```

输入示例（平坦化后）与输出（还原为顺序 `console.log` 调用）语义一致；原文用该脚本还原 `'4|3|8|5|4|0|2|3'` 样本。

## 变体与关联

- 变体：分发数组被加密或运行时生成时，先执行解码函数或断点取数组，再喂给 AST 脚本。
- 变体：`while...if...elseif` 平坦化需识别状态变量与比较条件，可能要先做位运算/不透明谓词化简。
- 关联：[[code-analysis-reverse-obfuscation-javascript-obfuscator-babel-ast-string-array-cleanup]]（字符串数组替换、别名消除与花指令清理）、[[code-analysis-reverse-obfuscation-jsjiami-v6-string-array-switch-order-extraction]]（jsjiami 的 switch 顺序表抠取）、[[code-analysis-reverse-obfuscation-python-ast-control-flow-flattening]]（Python 侧平坦化实现，可反向理解状态机）、[[code-analysis-reverse-obfuscation-javascript-obfuscator-self-defending-format-trap]]（先规避格式化陷阱）。
- 边界：`evaluate()` 不 confident、case fallthrough、共享块作用域或 default 位置特殊时，自动还原可能改变语义，需要人工核对。

## 检测与防御

- 检测（分析侧）：还原后用原脚本/浏览器实际执行结果对比，确认无语句丢失或顺序错误；保留 `continue` 之外的 `break`/异常路径。
- 防御（混淆侧）：分发数组运行时生成或加密、case 顺序动态计算、采用 `while...if...elseif` 与位运算状态比较、将关键逻辑下沉到 WebAssembly/自定义 VM，增加静态还原成本。
- 防御（业务侧）：控制流平坦化只是提高阅读成本，不能替代服务端校验；敏感算法与凭据不应只依赖前端混淆。
