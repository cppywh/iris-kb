---
id: code-analysis-reverse-windows-delphi-darde-form-event-map-symbols
title: Delphi 程序逆向定位校验逻辑：DarkDe4 解析窗体/控件/事件 + IDA MAP 导入 OllyDbg 恢复符号 + 常量搜索
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: delphi-darde-form-event-map-symbol-recovery
aliases:
- DarkDe4
- DarK 3.50
- Delphi 框架分析
- DFM Inspector
- Delphi 窗体事件 RVA
- IDA map file
- LoadMapEx
- 隐藏控件发现
tags:
- windows
- reverse
- delphi
- pe
- ollydbg
- ida
- map
- symbol-recovery
- crackme
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V801
  verified_at: '2026-11-15T04:57:00+08:00'
  notes: 已对照原文正文与全部58张图片核对：exeinfope/UPX、DarkDe4(控件ID Edit1=2E8/Edit2=2F0/Panel1=2D0、事件RVA)、IDA MAP勾选项、LoadMapEx 符号(@System@@LStrCmp、@Controls@TControl@GetText/SetVisible、@Dialogs@MessageDlg、@Sysutils@IntToStr)、常量搜索流程均一致；未执行样本
---

## 一句话结论

对 Delphi 编译的 Windows PE，先用 exeinfope 识别编译器与壳并脱壳，再用 DarkDe4（DarK 3.50）解析模块/窗体/控件/事件表——可发现运行时被隐藏的控件并拿到事件处理函数 RVA——同时把 IDA 生成的 map 文件经 LoadMapEx 插件导入 OllyDbg 恢复 Delphi RTL 符号，之后结合成功/失败字符串回溯 cmp/jcc、对比较常量做「查找所有常量」即可定位并还原多层校验逻辑。

## 原理

- **Delphi 保留大量框架元数据**：Delphi 编译的 PE 内含 RTL 单元信息与 DFM 窗体资源。DarkDe4 能解析出模块列表（含 RTL 异常类及地址）、单元/窗体（如 TForm1）、控件列表（名称+控件 ID）与事件表（FormCreate、Timer、MouseDown、DblClick、Click 等，均带 RVA）。
- **隐藏控件会暴露**：程序运行时用 `SetVisible(false)` 隐藏的输入框仍存在于窗体资源中，DarkDe4 的窗体树会显示它（本例 Edit2），从而提示存在额外的输入点及其双击事件，避免动态分析时漏掉校验分支。
- **事件 RVA 与控件 ID 是定位锚点**：事件表给出处理函数 RVA，脱壳后基址加上即可在 OllyDbg 跳转/下断；控件 ID（如 Edit1=0x2E8、Edit2=0x2F0、Panel1=0x2D0）可用于搜索形如 `[reg+0x2F0]` 的控件对象引用，定位 SetVisible/Enabled 等操作。
- **IDA map 恢复符号**：IDA 的 File → Produce file → create map file 导出函数/符号地址表；OllyDbg 通过 LoadMapEx 插件加载后，Delphi RTL 调用会显示为可读名称（如 `@System@LStrCmp`、`@Controls@TControl@GetText`、`@Controls@TControl@SetVisible`、`@Dialogs@MessageDlg`、`@Sysutils@IntToStr`），静态识别字符串比较、控件取值、消息框等语义大幅加快。
- **校验逻辑定位法**：在字符串窗口找「注册成功/失败」提示，回溯其上方连续的 `cmp/jcc` 组合得到各防护点；再对比较常量（本例 0xC34、0x230D、0x310、0x30C 等）在 OllyDbg 用「查找→所有常量」列出全部引用，逐条区分初值赋值、计数器累加与最终比较，配合动态调试确认寄存器语义（如 FormMouseMove 中 EAX/EDX 是鼠标横纵坐标）。
- **Delphi 文件 IO 识别**：连续出现 `ASSIGN` → `RESETTEXT` → `IOResult` 三个 RTL 调用，表示「打开文件并读内容、再检查 IO 结果」，提示该分支在做文件存在性/内容校验；结合 `@System@LStrCmp` 可还原比较的目标字符串。

## 触发条件

- 目标为 Windows 32 位 Delphi（exeinfope 显示 Borland Delphi 2.0-7.0）编译的 PE，未做强反调试/字符串加密；有壳时可先脱壳。
- 具备 exeinfope、DarkDe4（DarK）、IDA、OllyDbg 及 LoadMapEx 插件（缺失时把插件放入 OD 的 Plugin 目录）。
- 程序保留 DFM 窗体资源与 RTL 符号信息（未 strip/未用强混淆壳）。

## 利用步骤

1. exeinfope 查壳与编译器；若是 UPX 等压缩壳，先按 ESP 定律手动脱壳并用 ImportREC 修复 IAT（细节见关联卡），得到可静态分析的程序。
2. DarkDe4 加载脱壳文件：查看模块信息、窗体树（TForm1）、控件 ID 与事件表，记录隐藏控件、可疑事件（DblClick/MouseMove/Timer）及其 RVA。
3. IDA 打开同一文件，File → Produce file → create map file，勾选 Segmentation information/Dummy names 生成 `.map`。
4. OllyDbg → Plugins → LoadMapEx 导入 map；确认 `@System@LStrCmp`、`@Controls@TControl@GetText` 等 RTL 名称出现在反汇编注释中。
5. 字符串窗口定位成功/失败提示，回溯上方 cmp/jcc 群；对每个比较常量执行「查找 → 所有常量」，定位赋值/累加/比较位置及所属事件函数。
6. 在事件处理函数下断动态调试：确认参数含义（鼠标坐标、点击计数、控件状态），按事件表和控件 ID 还原出完整的校验流程与通过条件。

## PoC

无通用 PoC（针对具体样本的操作序列）。操作要点示意：

```text
exeinfope Ckme002.exe                 # 识别 UPX / Borland Delphi
# 脱壳（ESP 定律 + OD dump + ImportREC 修复 IAT）后：
DarK.exe -> 窗体/过程/控件            # 记录 Edit2=0x2F0、事件 RVA
IDA: File -> Produce file -> create map file -> Ckme002.exe.map
OD: Plugins -> LoadMapEx -> 载入 Ckme002.exe.map
OD: 右键 -> 查找 -> 所有常量 -> 0xC34 / 0x230D / 0x310 / 0x30C
OD: 事件 RVA 处 F2 下断，动态确认 EAX/EDX 等参数语义
```

## 变体与关联

- 脱壳部分（UPX 入口 pushad、ESP 硬件断点、OD dump、IAT 修复）见 `code-analysis-reverse-unpacking-upx-manual-esp-breakpoint-scylla` 与 `code-analysis-reverse-unpacking-opcode-search-popad-jmp-call-oep`，本卡不重复。
- Delphi 对话框输入定位（DialogBoxParamW → GetDlgItem 条件断点 → GetWindowTextA）见 `code-analysis-dynamic-debugging-delphi-dialog-getdlgitem-windowtext-locate`；本卡是静态框架解析与符号恢复路线。
- 其它框架的符号恢复见 `code-analysis-reverse-go-binary-layout-symbol-recovery`（Go）；crackme 密钥还原类卡（volume serial/volume name 等）可与本卡组合。
- 若 map 导入后无效果，检查 OllyDbg 位数/加载基址是否与 IDA 一致，以及插件是否放在正确目录。

## 检测与防御

- 逆向侧无通用检测；防御方应提高逆向成本：发布前去除/混淆 DFM 资源与 RTL 信息、运行时动态创建窗体与控件、加密成功/失败提示字符串、使用反调试与强壳（VM/加密壳）。
- 企业环境监控 DarkDe4/IDA/OllyDbg 等工具进程与调试器附加行为（`IsDebuggerPresent`、异常断点、硬件断点），限制普通用户调试权限。
- 对关键校验不要只依赖客户端本地判断；将授权逻辑放到服务端，避免通过静态分析+动态调试还原完整通过条件。
