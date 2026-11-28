---
id: code-analysis-dynamic-debugging-activex-oleaut32-dispcallfunc
title: IE ActiveX 控件方法定位：在 OLEAUT32!DispCallFunc 下断，单步 call ecx 进入控件方法实现
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: activex-oleaut32-dispcallfunc-breakpoint
aliases:
- ActiveX 控件调试
- DispCallFunc 断点
- IE 控件方法断点
- OLEAUT32 断点
- COM Invoke 跟进
- 旺旺控件调试
tags:
- reverse-engineering
- windows
- debugging
- activex
- com
- oleaut32
- ie
- breakpoint
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V788
  verified_at: '2026-11-14T22:29:07+08:00'
  notes: 已对照原文与图02-04核对：图02 x32dbg oleaut32 符号表 DispCallFunc(77105C16)；图03 命中 call ecx，ECX=1001AB7F(imageman.1001AB7F)、栈上可见超长 A 与 defaultU；图04 EIP=imageman.1001AB7F，进入 AutoPic 后 push [ebp+C] 调 WideCharToMultiByte。原理（GetIDsOfNames→Invoke→OLEAUT32!DispCallFunc→call ecx）与原文引用一致。未验证点：未在本机复跑；通用调试方法无受影响版本，affected_versions 留空；frontmatter 无 sources/source_url。dedup top1 为自身，近邻均为 JS/HTA 初始访问等，非同链；dup-scan 无涉及本卡 pair。
---

## 一句话结论

分析 IE 页面加载的 ActiveX 控件时，在 `OLEAUT32!DispCallFunc` 下断点，页面调用控件方法后 `Invoke` 会统一汇入该函数；单步执行到 `call ecx` 并 F7 跟进，即落在目标控件方法的真实入口，可据此把黑盒调用方法与 DLL 中的函数、IDA 伪代码对应起来。

## 原理

- 页面脚本（JS/VBS）对 `<object>` 调用 `target.Method(args)` 时，浏览器通过 COM `IDispatch` 派发：`GetIDsOfNames` 把方法名解析为 dispid，`Invoke` 再按 dispid 调用实现。`Invoke` 内部最终调用 `OLEAUT32!DispCallFunc`，由它按调用约定准备参数并执行 `call ecx`（ecx 为目标方法函数指针）。
- 因此在 `DispCallFunc` 下断，可在任意 ActiveX 方法被调用时命中；单步到 `call ecx` 后 F7 进入，即到达控件模块的方法入口（调试器标题/模块窗口显示 `模块名.dll` + 偏移，可换算基址）。
- 进入方法后可观察参数栈（如 `[ebp+C]` 是 BSTR/宽字符串指针）与后续 API（`WideCharToMultiByte` 等），再把该偏移拿到 IDA 中按交叉引用找调用者/伪代码，完成从「页面调用」到「二进制实现」的定位。
- 对无法拿到源码或符号的第三方控件，这是最直接的动态入口定位方式；比在导出函数逐个下断更高效，也不要求预先知道 CLSID 对应 DLL 中的函数名。

## 触发条件

- Windows + Internet Explorer 环境，页面可加载并实例化目标 ActiveX 控件（控件已注册/允许加载）。
- 调试器可 attach `iexplore.exe`（或以调试方式启动），具备 oleaut32 符号更佳（无符号也可按导出名断）。
- 存在可触发目标方法的 PoC 页面（`<object classid="clsid:...">` + 脚本调用）。

## 利用步骤

1. 确认控件模块与 CLSID：如阿里旺旺 6.50 的 `Pictool/ImageMan.dll`，页面以 `<object classid="clsid:128D0E38-1FF4-47C3-B0F7-0BAF90F568BF" id="target"></object>` 实例化。
2. 以 x32dbg/OD attach 运行中的 `iexplore.exe`，在符号或导出列表中给 `oleaut32!DispCallFunc` 下断（无符号时按导出地址）。
3. 打开/刷新 PoC 页面触发 `target.AutoPic(buffer, "defaultU")`，断点命中。
4. 单步执行到 `call ecx`，F7 进入；确认 EIP 位于控件 DLL 的方法入口（如 `imageman.1001AB7F`）。
5. 在方法内观察参数与 API（`WideCharToMultiByte`、`strrchr`、`mbsnbcpy` 等），记录模块+偏移，转 IDA 查看伪代码与交叉引用。
6. 若方法内部再调用子函数（如 `sub_1001C310` 包装 `_mbsnbcpy`），继续 F7/F8 跟进并对照 IDA 分析危险操作。

## PoC

```html
<html>
<body>
<object classid="clsid:128D0E38-1FF4-47C3-B0F7-0BAF90F568BF" id="target"></object>
<script>
var buffer = '';
while (buffer.length < 2068) buffer += "A";
alert("bp*");
target.AutoPic(buffer, "defaultU");
</script>
</body>
</html>
```

```text
# 调试器操作：
# bp oleaut32!DispCallFunc
# 命中后单步至 call ecx，F7 进入 -> 控件方法入口
# 原文实测进入 imageman.1001AB7F（AutoPic），参数区可见 4141... 缓冲区
```

## 变体与关联

- 变体：同时给 `GetIDsOfNames`/`Invoke` 下断可观察方法名解析过程；对 VBScript 调用失败而 JScript 成功的怪例，可在两种宿主下分别断点对比（原文提到 VBS PoC 未 crash、JS PoC crash 的现象）。
- 关联：[[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]（GUI 消息断点定位处理函数，另一类「从外部行为定位内部函数」技法）、[[binary-pwn-stack-win32-activex-mbsnbcpy-pointer-diff-underflow]]（本文同案例的漏洞分析）。
- 边界：IE/ActiveX 已淘汰的环境不可用；控件被沙箱/低权限 IE 保护模式限制时行为可能不同。

## 检测与防御

- 该卡为分析方法，无攻击面本身；防御视角：限制或禁用不必要的 ActiveX 控件（kill-bit）、使用现代浏览器、对第三方控件做白名单与签名校验，可降低第三方控件漏洞被利用的机会。
- 对软件厂商：对控件方法入口做参数长度/格式校验，避免把未校验 BSTR 直接交给不安全字符串函数。
