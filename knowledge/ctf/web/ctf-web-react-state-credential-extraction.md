---
id: ctf-web-react-state-credential-extraction
title: React 前端状态凭据提取：DevTools Components hooks、bundle 搜索 useState 初始值与断点堆栈
type: scenario
domain: ctf
path: ctf/web
technique: react-state-credential-extraction
aliases:
- React state 泄漏账号密码
- reactFiber memoizedState
- React DevTools 看 hooks
- bundle 搜索 useState 凭据
- 前端状态里找密码
- Redux state 凭据
tags:
- ctf
- web
- react
- javascript
- client-side
- credential-leak
- devtools
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V742
  verified_at: '2026-11-14T08:21:26+08:00'
  notes: 已对照原文与10张图逐张核对：图01 React DevTools Components 显示 hooks State "root"/"qazwsx!!!" 与 react-dom@18.2.0；图02/03 bundle main.50d60c7a.js 中 r=(0,e.useState)('root')、a=(0,e.useState)('qazwsx!!!')、onSubmit 中 o===r[0] && c===a[0] 成功则 console.log('登录成功')/n(o)/window.location.href='/'，与卡内 PoC 片段一致；图04 登录后 Home 显示 HTTP3 request /flag.html。已核实卡内『前端只比较状态值』有截图代码支持。图01 的 react-dom@18.2.0 属目标环境版本，非受影响版本，不设 affected_versions。dedup top 候选均为 React Flight/Actions RCE 等不同场景（new）。未验证点：未复现该题；bundle 其余细节未展开；frontmatter 无 sources/source_url（来源 xz.aliyun.com/news/11836）。
---

## 一句话结论

当应用把账号口令、token 或密钥放在 React 的 state/props 里（包括硬编码为 `useState` 初始值、或存入 Redux store），攻击者不需要任何后端漏洞即可提取：用 React DevTools 的 Components 面板读取 hooks 状态、在打包后的 JS 里搜索 `useState` 初始值、或对提交逻辑下断点回溯状态来源；文章在登录页拿到 `root/qazwsx!!!` 后直接进入后台。

## 原理

- React 16.8+（引入 Fiber）会在真实 DOM 节点上挂 `reactFiber$xxxx` 一类属性，指向该 DOM 对应的 FiberNode；FiberNode 的 `memoizedProps`/`memoizedState` 保存组件 props 与 hooks 状态，Hooks 的 `memoizedState` 是按 `useState` 调用顺序串起来的链表。旧版 React 使用 `reactInternalInstance$xxxx`，state 是普通对象。
- 因此只要浏览器能加载页面，就能通过 DevTools（Components/React DevTools）或 JS 直接遍历 Fiber 拿到状态值；文章环境把用户名和密码作为两个 `useState` 的初始值硬编码在 bundle 中，DevTools 里直接显示 `State: "root"`、`State: "qazwsx!!!"`。
- 前端登录判断只比较状态值（`o===r[0] && c===a[0]`），不经过服务端校验；拿到这两个值即可通过前端校验、设置跳转目标并进入后台。
- 若凭据来自 Redux store（比赛提示 `Username and password store in React Redux state`），则可通过 React DevTools 的 Components/Profiler 树或页面上的 store 实例读取；若密码先做了 md5 等哈希，打字特征不明显，可在 `onSubmit` 断点处沿调用栈回溯状态赋值与比较逻辑。

## 触发条件

- 目标为 React（16.8+ 或旧版）单页应用，登录/敏感逻辑在客户端完成或至少依赖客户端状态。
- 凭据、token 或密钥存在于组件 state/props/Redux store，或作为 `useState` 初始值被打包进 JS。
- 攻击者可正常打开站点并使用浏览器开发者工具（无需账号）。
- 后端没有对后续接口做独立的服务端鉴权（若后端仍有校验，凭据值可用于下一步爆破/登录尝试）。

## 利用步骤

1. 安装 React DevTools，打开 Components 面板，选中登录组件，查看右侧 props 与 hooks 的 State 列表（文章的两个 State 即 `root` 与 `qazwsx!!!`）。
2. 不想装插件时，在 Sources 面板全局搜索（Ctrl+Shift+F）`useState`、`password`、`token`、`login`、`onSubmit` 等关键字，定位初始值：
   `r = (0,e.useState)('root')`、`a = (0,e.useState)('qazwsx!!!')`。
3. 若 bundle 已混淆/密码为哈希，在提交按钮对应的事件处理函数下断点，提交一次表单，查看作用域与调用栈中 state 的赋值来源。
4. 用提取到的凭据完成前端登录；页面跳转后继续按提示获取下一阶段入口（文章为 HTTP/3 服务，见关联卡）。

## PoC

打包后 JS 中的关键片段（文章原文）：

```js
function h(t){
  var n = t.saveToken,
      r = (0,e.useState)('root'),
      a = (0,e.useState)('qazwsx!!!'),
      ...
  return (0,p.jsxs)('form', {
    onSubmit: function (e) {
      e.preventDefault();
      o===r[0] && c===a[0]
        ? (console.log('登录成功'), n(o), window.location.href='/')
        : alert('Invalid username or password');
    },
    ...
  });
}
```

DevTools Components 面板同步显示 hooks：`State: "root"`、`State: "qazwsx!!!"`，与源码一致，证实凭据硬编码在前端状态。

## 变体与关联

- Redux/Vuex/Pinia 等全局 store、`sessionStorage`/`localStorage`、IndexedDB 中的 token 同属“客户端信任”问题，读取方式不同但思路一致。
- 客户端加密密钥硬编码见 `ctf-web-client-aes-score-forgery-hardcoded-key-iv`；客户端 wasm 逻辑篡改见 `ctf-web-wasm-client-game-logic-tamper-proof-forgery`。
- 拿到凭据后若后续服务只在特定协议上暴露（HTTP/3），见 `ctf-web-http3-quic-curl-docker-access`。
- JS 断点/调用栈定位技巧与浏览器逆向调试卡（Sources 断点、调用栈）互通。

## 检测与防御

- 绝不在前端代码/状态中存放真实凭据或长期密钥；构建流程加入 secret scanning，打包产物不包含测试/默认账号。
- 前端校验只做体验，所有权限判断和敏感操作必须在服务端重新校验并签发会话。
- 登录接口应有服务端限速、审计与异常告警；发现前端硬编码凭据时视为泄露并轮换。
- 红队视角：审查 SPA 的 bundle 与运行时状态是低成本的凭据发现手段，应在授权测试范围内优先尝试。
