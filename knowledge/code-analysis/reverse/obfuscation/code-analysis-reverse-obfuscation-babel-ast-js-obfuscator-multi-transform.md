---
id: code-analysis-reverse-obfuscation-babel-ast-js-obfuscator-multi-transform
title: Babel AST 自动化 JS 混淆器：成员访问转 []、标识符 Unicode、字符串双 base64/数组化、数值异或、二项式转函数与指定行 eval 加密
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: babel-ast-js-obfuscator-multi-transform
aliases:
- Babel AST 混淆
- js_confuse
- AST 代码混淆器
- JS 动态混淆
tags:
- javascript
- obfuscation
- babel
- ast
- anti-analysis
- evasion
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V845
  verified_at: '2026-11-16T04:57:34+08:00'
  notes: 已对照原文与 21 张图片核对：Babel 7.16.8 全局安装/NODE_PATH、parser-traverse-types-generator 管线、MemberExpression computed/StringLiteral、Identifier string2unicode、double_b64_decode 字符串加密、num2add+num2xor 双层异或减法、Arr 数组混淆与 decode(Arr[i])、BinaryExpression 转随机函数、FunctionDeclaration 除 return 外逐条 eval(double_b64_decode(...))、compact/comments 参数、digui(10)=55 验证均与原文代码及截图一致；动态混淆仅作者构想，卡片已注明未实现。dedup 复核：top 均为反混淆侧卡（javascript-obfuscator 0.8817、CFF restore 0.8868），方向为分析/还原而非生成侧实现，非同一链；当前重跑出现的 duplicate 为卡片自身 self-match。affected_versions 原文无组件版本区间，未设置。未验证点：未实际运行混淆器 PoC。
---

## 一句话结论

利用 Babel 的 `@babel/parser` → `@babel/traverse`/`@babel/types` → `@babel/generator` 三段式管线，可以在不改变 JS 运行语义的前提下批量把成员访问改成 `[]`+字符串、标识符转 `\u` 转义、字符串替换为双 base64 解码调用或大数组下标、数字替换为双层异或/减法表达式、二项式包装为随机名函数、函数体逐行转 `eval(double_b64_decode(...))`，从而把前端的业务逻辑（含硬编码接口、密钥、鉴权流程）变成难以人工阅读的混淆代码；若把混淆器接到 Web 中间件并按请求时间戳/指纹取随机参数，还能做到每次响应 JS 结构都不同的动态混淆。

## 原理

- **为什么用 AST 而不是正则替换**：混淆必须保证代码语义等价。AST 由词法/语法分析产生，节点类型明确（`Identifier`、`StringLiteral`、`NumericLiteral`、`MemberExpression`、`BinaryExpression`、`CallExpression` 等），在节点层面替换后由 `generator` 重新输出代码，不会像字符串替换那样误伤注释、字符串内容或破坏语法。Babel 的流程：`parser.parse(code)` 得到原始 AST；`traverse(ast, visitor)` 深度优先遍历并按 visitor 修改树；`generator(ast, {compact, comments})` 生成新代码。
- **对象访问改为 `[]`**：`MemberExpression.computed=false` 表示 `obj.prop`，`true` 表示 `obj["prop"]`。把 `computed` 置 `true`、`property` 由 `Identifier` 换成 `StringLiteral` 后，属性名变成可拼接、可加密的字符串，配合字符串加密即可隐藏 API 名（`console["log"]`、`window["Test"]`）。
- **标识符 Unicode 转义**：`Identifier.name` 直接替换为 `\uXXXX` 形式（每个字符 `\u00` + 十六进制码），JS 引擎解析时还原为同一标识符，语义不变但肉眼难读。
- **字符串双 base64**：新增 `double_b64_decode(s)=atob(atob(s))`，把每个 `StringLiteral` 替换成 `double_b64_decode("...")` 调用，明文常量从代码中消失。注意解密函数自身也要再做混淆，否则等于把钥匙明文放在旁边。
- **数值异或/减法**：异或满足自反性 `a^b=c ⇔ a^c=b`。对 `NumericLiteral` 生成随机 key，替换为 `(k1^k2) - (k3^k4)` 这样的两层二项式，表达式每次运行/每次生成都不同，静态搜索常量失效。
- **数组混淆**：把所有字符串集中进一个大数组 `Arr`，原位替换为 `decode(Arr[i])`；再插入数组乱序 IIFE（`push(shift())`）与还原 IIFE（`unshift(pop())`），使下标与实际元素顺序对不上，必须执行还原函数后才能取到正确字符串。
- **二项式转函数（花指令）**：把 `a+b` 之类 BinaryExpression 替换为随机命名函数 `_xxxx(a,b)` 调用，并把该函数声明 unshift 到 Program 体首部，增加调用链与阅读负担，运行结果不变。
- **指定行加密**：遍历 `FunctionDeclaration.body.body`，对除 `return` 外的每条语句先用 `generator(node).code` 还原为源码字符串，双 base64 加密后替换为 `eval(double_b64_decode("..."))`；运行时 eval 还原执行原语句，静态看函数体只剩一串密文。
- **动态混淆的可行性**：文章提出把混淆器与 Web 中间件绑定，按请求时间戳或用户指纹作为盐，使同一份源码每次生成的结构（函数名、异或 key、数组顺序）不同；这会让基于固定特征的自动化反混淆失效，但作者只给出思路、未给实现。

## 触发条件

- 目标是浏览器端 JS（前后端分离站点、SPA、Electron/小程序等），源代码要作为静态资源下发，天然可被阅读；混淆用于提升逆向/抄袭/接口抓取成本。
- 构建机安装 Node 与 `@babel/generator`、`@babel/parser`、`@babel/traverse`、`@babel/types`（文章用 babel 7.16.x，全局安装并设置 NODE_PATH）。
- 代码中不能依赖被替换节点的精确源码位置（如 sourcemap 调试、动态 import 路径拼接需自行排除）。
- 运行环境支持 `atob`、`eval`（浏览器/Node 均可；CSP 禁止 `unsafe-eval` 时指定行加密方案不可用）。

## 利用步骤

1. 用 `parser.parse(source)` 解析源码得到 AST。
2. 组合 visitor：
   - `MemberExpression`：`computed=false` 时把 `property.name` 写入 `StringLiteral` 并置 `computed=true`。
   - `Identifier`：`path.replaceWith(t.Identifier(string2unicode(name)))`，随后 `path.skip()` 防止把新生成的标识符再编码造成死循环。
   - `StringLiteral`：替换为 `double_b64_decode("双base64")` 调用；或改为 `Arr[index]` 并收集字符串。
   - `NumericLiteral`：替换为 `(k1^k2) - (k3^k4)` 二项式，`path.skip()`。
   - `BinaryExpression`：替换为随机名函数调用，并向 Program 首部插入函数声明。
   - `FunctionDeclaration`：把 body 中非 return 语句逐条 `generator(...).code` → 双 base64 → `eval(decode(...))`。
3. 在 Program 首部 `unshift` 解密函数与 `Arr` 数组声明（若使用数组混淆）。
4. `generator(ast, {compact:true, comments:false}).code` 输出压缩后的混淆代码。
5. 功能验证：对同一输入分别执行原代码与混淆代码，比对输出（文章用递归斐波那契函数 `digui(10)` 验证均输出 55）。
6. 若要动态混淆：在 Web 中间件每次请求时以时间戳/指纹为随机种子重新执行上述管线并返回新代码。

## PoC

```javascript
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;
const t = require("@babel/types");
const generator = require("@babel/generator").default;

let ast = parser.parse('var a = 3; console.log(a.replace(/a/g, ""));');

traverse(ast, {
  NumericLiteral(path) {            // 数值 -> (k1^k2) - (k3^k4)
    let v = path.node.value;
    const rnd = () => parseInt(Math.random() * 999999, 10);
    let k1 = rnd(), k2 = rnd();     // (k1^k2) 作为被减数
    let k3 = rnd(), k4 = rnd();     // (k3^k4) 作为减数
    path.replaceWith(t.binaryExpression('-',
      t.binaryExpression('^', t.numericLiteral(k1), t.numericLiteral(k2)),
      t.binaryExpression('^', t.numericLiteral(k3), t.numericLiteral(k4))));
    path.skip();
  },
  MemberExpression(path) {          // obj.prop -> obj["prop"]
    if (path.node.computed === false) {
      path.node.property = t.stringLiteral(path.node.property.name);
      path.node.computed = true;
    }
  }
});
console.log(generator(ast, {compact: true, comments: false}).code);
```

```javascript
// 字符串加密 + 数组混淆核心（节选）
function double_b64_encode(s){ return btoa(btoa(s)); }
let strList = [];
const visitor = {
  StringLiteral(path) {
    let enc = double_b64_encode(path.node.value);
    let idx = strList.indexOf(enc);
    if (idx === -1) idx = strList.push(enc) - 1;
    path.replaceWith(t.callExpression(t.identifier('double_b64_decode'),
      [t.memberExpression(t.identifier('Arr'), t.numericLiteral(idx), true)]));
  }
};
```

## 变体与关联

- 手工混淆基线（文章前半部分）：`[]` 访问、`\x`/`\u`/`fromCharCode` 编码、jsfuck（仅 `()[]!+` 六字符 + constructor 取 Function）、数组乱序、二项式转函数、`switch` 控制流平坦化、逗号表达式插无效语句；AST 方案是把这些手法自动化、参数随机化。
- 与 JavaScript Obfuscator 类工具（obfuscator.io 的 string array/RC4/switch 顺序）思路一致，对应本库中 javascript-obfuscator、jsjiami 等去混淆卡；本卡补的是「生成侧」实现。
- 与 C++ constexpr 编译期字符串加密卡同属「静态特征消除」类生成技术；与 OLLVM 控制流平坦化卡同属「增加逆向成本」的变换族。

## 检测与防御

- 反混淆：对输出做 AST 常量折叠（`(k1^k2)-(k3^k4)` 可直接求值、`double_b64_decode("...")` 可静态还原）、提取 `Arr` 后执行乱序还原函数、把 `eval(decode(...))` 替换回源码字符串再格式化；对动态混淆则需按会话抓取多份 JS 做差分，找出稳定的语义骨架。
- 防御前端代码泄露的根本是不要在前端放秘密（密钥、内部接口签名逻辑应放服务端）；混淆只能提高成本。可加 CSP 禁止 `eval`（`unsafe-eval` 移除）以直接破坏指定行加密方案。
- 检测恶意/被篡改 JS：监控页面中异常的大数组 + `atob`/`eval`/`fromCharCode` 组合、`\u` 转义标识符密度、随机命名函数爆炸等混淆特征。

## 局限与不确定性

- 文章为混淆器实现教程，未给出真实对抗案例；动态混淆仅为设计构想，无实现与效果数据。无组件版本区间，affected_versions 省略。
