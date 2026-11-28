---
id: tools-xray-rust-cel-poc-scanner
title: Rust 复刻 xray HTTP POC 扫描：serde-tuple-vec-map 保序解析 YAML set，cel-interpreter 二次开发执行 r0()&&r1() 规则闭包
type: scenario
domain: tools
path: tools
technique: xray-poc-rust-cel-engine
aliases:
- xray POC Rust 实现
- serde-tuple-vec-map 保序
- cel-interpreter 二次开发
- CEL 规则引擎
- r0() && r1()
- xray POC 解析
tags:
- tools
- scanner
- rust
- xray
- cel
- yaml
- serde
- poc
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V737
  verified_at: '2026-11-14T06:48:35+08:00'
  notes: 已对照原文（无图）核对：serde-tuple-vec-map 保序解析 set/rules、Template 结构体字段、全局/子/孙三层 Context、randomInt/bcontains/randomLowercase/string 注册、rule 异步闭包发 HTTP 并执行 expression、外层 r0()&&r1() 短路求值与 Program::compile/execute 返回 CelType::Bool 均与原文代码一致；cel-interpreter/cel-parser 二次开发与『仅适配本项目 POC』的限定与原文一致。dedup 无重复候选，链接卡存在，路径 tools 合法。原文为工具开发记录，未执行编译/PoC。
---

## 一句话结论

用 Rust 复刻 xray 的 HTTP POC 扫描分两步：解析端用 serde + `serde-tuple-vec-map` 把 YAML 里的 `set`/`rules` 反序列化成有序 `Vec<(String, ...)>`，保留「先执行 `reverse()`、再把 `reverse.url` 赋给 `reverseURL`」这类顺序语义；执行端基于 `cel-interpreter`/`cel-parser` 二次开发 CEL 引擎——全局 ctx 注册 `randomInt`/`bcontains`/`randomLowercase`/`string` 等函数，子 ctx 注入 `set` 生成变量，孙 ctx 把每条 rule 注册成内部发 HTTP 请求的异步闭包，最后编译执行外层 `expression`（如 `r0() && r1()`），靠 CEL 短路求值按序扫描、命中即停。

## 原理

- **YAML 的 map 顺序有语义**：xray POC 的 `set` 段中，后面的变量会引用前面生成的值（`reverse: newReverse()` 后 `reverseURL: reverse.url`）。用 `HashMap` 会丢顺序，`BTreeMap` 只保证排序而非书写顺序，因此需要 `serde-tuple-vec-map` 把 map 反序列化为 `Vec<(String, T)>`，保持原始 JSON/YAML 顺序。
- **模板结构**：`Template { name, transport, set, payloads, rules, expression, detail }` 等字段按 YAML 原始格式映射为 `String`/`Vec`/`Option`，用 `#[serde(rename = "...", default)]` 适配命名与缺省值。
- **xray 用 Google CEL 表达动态逻辑**：rule 的 `expression` 与最外层 `expression` 都是 CEL 文本（如 `status == 200`、`r0() && r1()`），需要能执行动态文本的表达式引擎；Rust 生态没有完整官方 CEL 库，作者选择 `cel-interpreter` + `cel-parser` 二次开发。
- **上下文分层**：
  1. 全局 ctx：注册公共函数 `randomInt`、`bcontains`、`randomLowercase`、`string`。
  2. 子 ctx（`Context::from_parent`）：把本 POC 的 `set` 结果以 `{{变量名}}` 为键注入，供表达式引用。
  3. 孙 ctx：为每条 rule 注册同名异步函数，函数闭包内执行 HTTP 请求、把响应（status/body/headers 等）存回孙 ctx，并执行该 rule 的 `expression`。
- **短路求值即扫描顺序**：编译执行外层 `expression`，CEL 先调 `r0()`，为 false 直接返回 false（POC 不命中）；为 true 才继续 `r1()`，最终 bool 即扫描结果。
- **Rust 的难点**：异步闭包保存进 map 并执行涉及所有权、生命周期与 `Future` 装箱，作者称这是实现中第二难的部分（另文介绍）；CEL 库不完整则是第一大障碍，该引擎只保证适配本项目 POC，不保证通用。

## 触发条件

- 需要批量复用/自研 xray POC 扫描能力（自定义调度、并发、结果入库）。
- Rust 开发环境与异步运行时（tokio 等）；能接受对 CEL 子集的有限支持。
- 目标 POC 仅使用常见的 xray 函数与表达式语法。

## 利用步骤

1. 定义 `Template` 与 `TemplateRule` 结构体，`set`/`rules` 用 `#[serde(with = "tuple_vec_map", default)]` 保持顺序。
2. 读取 `.yml` POC 文件，serde_yaml 反序列化为 `Template`。
3. 创建全局 `Context`，注册 `randomInt`/`bcontains`/`randomLowercase`/`string` 等异步函数。
4. 为每个 POC 创建子 `Context`，遍历 `set` 生成变量并以 `{{name}}` 键注入；需要先执行 `reverse()` 等生成器再取属性。
5. 创建孙 `Context`，为 `rules` 中每条 rule 注册同名异步闭包：闭包内根据 rule 配置发起 HTTP 请求，保存响应，再执行 rule 的 `expression`。
6. `Program::compile(&t.expression)?.execute(context).await`，结果为 `CelType::Bool(true)` 即 POC 命中。
7. 对大量目标调度时在外层做并发控制与超时；注意 `randomInt`/`randomLowercase` 等函数生成的回连/随机串要与 reverse 服务配合。

## PoC

```rust
pub struct Template {
    pub name: String,
    pub transport: String,
    #[serde(with = "tuple_vec_map", default)]
    pub set: Vec<(String, String)>,
    pub payloads: Option<bool>,
    #[serde(with = "tuple_vec_map", default)]
    pub rules: Vec<(String, TemplateRule)>,
    pub expression: String,
    pub detail: TemplateDetail,
}
```

```rust
// 全局 ctx
let mut ctx: Context = Default::default();
ctx.add_async_function("randomInt", randint());
ctx.add_async_function("bcontains", bcontains());
ctx.add_async_function("randomLowercase", random_lowercase());
ctx.add_async_function("string", string());

// 子 ctx：注入 set 变量（顺序由 Vec 保证）
let mut context = Context::from_parent(&ctx);
for (k, _) in t.set.iter() {
    set.insert("{{".to_string() + &k + "}}",
               context.get_variable(k).await?.to_string());
}
context.add_variable("set", set.into());

// 孙 ctx：注册 rule 异步闭包
let mut context = Context::from_parent(&context);
for (k, mut rule) in t.rules {
    context.add_async_function(&k, get_http_async_closure(req.clone(), rule));
}

// 执行外层表达式
match Program::compile(&t.expression).unwrap().execute(context).await {
    Ok(CelType::Bool(res)) => return Ok(res),
    Ok(other) => return Err(CelError::Custom(format!("未预料结果 {:?}", other))),
    Err(e) => return Err(e),
}
```

## 变体与关联

- 若只做简单 POC（`status == 200`），可以跳过 CEL 直接解析固定表达式；复杂 POC 才需要完整 CEL 支持。
- 与 xray 本体及加密流量联动扫描的用法见 [[tools-burp-autodecoder-xray-encrypted-body-adapter-scan]]。
- 扫描器调度、结果去重与并发控制可参考其他自研扫描器卡（如 OneScan、Yakit）。

## 检测与防御

- 作为防守方：理解 POC 引擎有助于识别扫描流量——同一目标短时间内按 `r0`/`r1` 顺序出现的多条特征请求、`randomInt`/`randomLowercase` 生成的随机路径或参数、以及 reverse 回连特征。
- 对自研扫描器：仅在授权范围内使用，控制并发与速率，避免触发业务限流或造成拒绝服务。
- 扫描结果需人工复核，CEL 子集不支持或 POC 编写差异会造成漏报。
