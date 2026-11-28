---
id: code-analysis-reverse-windows-ring0-inline-hook-ntopenfile-e9-trampoline
title: Ring0 Inline Hook NtOpenFile：SSDT 索引 116 取函数地址，在 +3 处写 E9 rel32，CR0.WP 关写保护，钩子重放原 5 字节后跳回 +8
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ring0-inline-hook-ntopenfile-ssdt-e9-trampoline
aliases:
- ring0 inline hook
- 内核 inline hook
- NtOpenFile hook
- SSDT 索引取函数地址
- E9 jmp 内核 hook
- CR0 WP 关写保护
- 驱动 hook 系统调用
- keServiceDescriptorTable
tags:
- windows
- kernel
- rootkit
- inline-hook
- ssdt
- driver
- cr0-wp
- trampoline
- ntopenfile
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V843
  verified_at: '2026-11-16T03:31:22+08:00'
  notes: 已对照原文与8张图(含gif)核对；ntdll!ZwOpenFile mov eax,74h、dd KeServiceDescriptorTable=80505450、dd+74*4=8057b182、u 入口 8bff/55/8bec/33c0/50、PCHunter 索引116地址一致均与img01-04/06相符；E9 patch计算、CR0.WP清/置位、pushad/pushfd、ReAddress=Start+8、卸载写回 Old_code 与原文代码一致；gif 为XP虚拟机 PCHunter/DebugView 演示。原文未给系统版本区间（32位环境由地址与截图判断），未设 versions；jmp ReAddress 汇编器差异已在卡中注明
---

## 一句话结论

在 32 位 Windows 内核驱动里，先用 ntdll 桩 `mov eax, 74h` 得到系统调用号 0x74（十进制 116），再 `KeServiceDescriptorTable.ServiceTableBase[116]` 取到 `NtOpenFile` 的起始地址（原文环境 0x8057b182）；保留函数开头 3 字节 `8B FF 55`（`mov edi,edi; push ebp`）不动，从 +3 起把 5 字节 `8B EC 33 C0 50`（`mov ebp,esp; xor eax,eax; push eax`）备份后用 `E9 rel32` 覆盖为跳到自定义 `NewNtOpenFile`；钩子内 `pushad/pushfd` 保存现场、调用过滤函数打印当前进程名，再补回原 5 字节指令并跳回 `StartAddr+8`。修改只读的内核代码页前用内联汇编清 CR0 的 WP 位（bit16），写完恢复；驱动卸载时把备份的 5 字节写回即还原。

## 原理

- **定位目标函数**：用户态 `ntdll!ZwOpenFile` 桩是 `mov eax, 74h; mov edx, offset SharedUserData!SystemCallStub; call dword ptr [edx]; ret 18h`，`0x74` 即 SSDT 索引 116。`KeServiceDescriptorTable` 是 ntoskrnl 导出的全局变量（结构体首字段 `ServiceTableBase` 指向函数指针数组），驱动中 `__declspec(dllimport)` 声明后可直接 `ServiceTableBase[116]` 取出 `NtOpenFile` 起始地址，原文用 PCHunter 的 SSDT 列表核对地址一致。
- **为什么从 +3 开始覆盖**：`NtOpenFile` 开头为 `8B FF`（mov edi,edi）、`55`（push ebp）、`8B EC 33 C0 50`（mov ebp,esp; xor eax,eax; push eax）。E9 跳转需要 5 字节空间，作者保留前 3 字节（调用时先正常执行 `mov edi,edi; push ebp`），从 +3 起覆盖 5 字节。钩子执行完自己的逻辑后必须**补执行这 5 字节原指令**，否则栈帧/寄存器状态不对。
- **E9 相对跳转计算**：`jmp_code[0]=0xE9`，后 4 字节 `jmpAddr = (ULONG)NewNtOpenFile - (StartAddr + ChangeAddr) - 5`；CPU 执行完 5 字节 patch 后 EIP=StartAddr+8，加上 rel32 正好落到 `NewNtOpenFile`。32 位内核空间都在同一 2GB 地址范围附近，E9 的 ±2GB 限制通常不构成问题，因此不需要 64 位那种 `mov reg,imm/jmp reg` 绝对跳转。
- **写只读内核页**：内核代码段页表项是只读的，`RtlCopyMemory` 直接写会触发写保护异常。用内联汇编读 CR0、`and eax, ~0x10000` 清 WP 位（bit16）后可写，写完 `or eax, 0x10000` 恢复。原文用 `ShutPageProtect/OpenPageProtect` 两个 naked 函数包住 `RtlCopyMemory(Old_code, StartAddr+3, 5)` 与 `RtlCopyMemory(StartAddr+3, jmp_code, 5)`。
- **覆盖字节的选择约束**：要覆盖的 5 字节必须是固定的指令编码，不能落在运行时才确定的重定位地址/全局变量上，否则备份与重放的值可能不一致，跳回后行为异常。
- **钩子函数**：`_declspec(naked) NewNtOpenFile` 用 `pushad/pushfd` 保存通用寄存器与标志位，`push p; call FilterNtOpenFile`（`p` 为全局字符串），过滤函数用 `PsGetCurrentProcess() + 0x174` 读 EPROCESS 的进程名并 `KdPrint` 输出，从而观察哪些进程调用了 `NtOpenFile`；随后 `popfd/popad` 恢复现场，补执行 `mov ebp,esp; xor eax,eax; push eax`，再跳到 `ReAddress = StartAddr + 3 + 5 = StartAddr + 8` 继续原函数。
- **卸载还原**：`UnHookNtOpenFile` 再次关 WP，把 `Old_code` 的 5 字节写回原地址并恢复 WP；`DriverEntry` 中调用 hook、设置 `DriverUnload` 回调即可。
- **平台与检测边界**：原文调试环境为 32 位 Windows（截图中的地址 0x8057b182、SSDT 索引 116 与 PCHunter 界面），这类「改内核代码 + 清 CR0.WP」在 x64 上会被 PatchGuard/KPP/HVCI 直接检测或阻止，现代 EDR 也会做内核代码完整性校验；`PsGetCurrentProcess()+0x174` 的进程名偏移随 Windows 版本变化，跨版本必须重新确认。原文代码里 `jmp ReAddress` 在部分汇编器下需写成 `jmp dword ptr [ReAddress]` 或 `push ReAddress; ret` 才能跳到保存的返回地址，实际编译时需按工具链调整。

## 触发条件

- 已能加载签名/测试模式内核驱动（管理员权限，禁用驱动签名强制或使用可加载驱动），目标为 32 位 Windows 内核（原文环境）。
- 目标系统未启用 PatchGuard/HVCI/内核代码完整性保护，允许修改只读内核代码页。
- 需要 hook 的系统调用索引已知（本例 NtOpenFile = 0x74），且函数入口有足够且可重放的固定指令字节。
- 驱动可 `dllimport` 引用 `KeServiceDescriptorTable` 导出符号（ntoskrnl）。

## 利用步骤

1. 在 WinDbg 中 `u ntdll!ZwOpenFile`，读取桩开头的 `mov eax, 74h` 得到 SSDT 索引；`dd KeServiceDescriptorTable` 取 `ServiceTableBase`，`dd <base> + 74*4` 读出 `NtOpenFile` 地址，`u` 反汇编确认入口字节（原文为 0x8057b182）。
2. 在驱动中声明 `ServiceDescriptorEntry` 结构体与 `KeServiceDescriptorTable`，`StartAddr = ServiceTableBase[116]`。
3. 确定要覆盖的 5 字节窗口（原文 ChangeAddr=3），确认窗口内是固定指令 `8B EC 33 C0 50`，备份到 `Old_code[5]`。
4. 计算并构造 E9 patch：`jmpAddr = NewNtOpenFile - StartAddr - ChangeAddr - 5`；`jmp_code[0]=0xE9`，后 4 字节写入 jmpAddr。
5. 关闭 CR0.WP，`RtlCopyMemory(StartAddr+3, jmp_code, 5)` 覆盖，恢复 WP。
6. 编写 naked 钩子：保存寄存器/标志，调用过滤函数（如打印 `PsGetCurrentProcess()+0x174` 进程名），补回原 5 字节，`jmp` 回 `StartAddr+8`。
7. 驱动加载后触发任意文件打开操作，DebugView/KdPrint 观察输出确认 hook 生效；卸载驱动时把 `Old_code` 写回原地址恢复。
8. 若目标为 x64/启用 PatchGuard 的环境，不要直接照搬：需要另选不触发完整性检查的 hook 面（如 SSDT 表项、回调、IRP hook 等），或评估 HVCI 限制。

## PoC

核心代码（按原文整理，32 位驱动；省略头文件与日志细节）：

```c
typedef struct ServiceDescriptorEntry {
    unsigned int* ServiceTableBase;
    unsigned int* ServiceCounterTableBase;
    unsigned int NumberOfServices;
    unsigned char* ParamTableBase;
} ServiceDescriptorTableEntry_t;
__declspec(dllimport) ServiceDescriptorTableEntry_t KeServiceDescriptorTable;

ULONG StartAddr, ReAddress;
UCHAR Old_code[5];
char* p = "r0 InlineHook";

void FilterNtOpenFile(char* p) {
    KdPrint(("%s\r\n", p));
    KdPrint(("name:%s\r\n", (char*)PsGetCurrentProcess() + 0x174));  // EPROCESS 进程名偏移按版本确认
}

void _declspec(naked) NewNtOpenFile() {
    __asm {
        pushad
        pushfd
        push p
        call FilterNtOpenFile
        popfd
        popad
        mov ebp, esp
        xor eax, eax
        push eax
        jmp dword ptr [ReAddress]   // 原文写 jmp ReAddress，按汇编器调整
    }
}

void _declspec(naked) ShutPageProtect() {  // 清 CR0.WP
    __asm { push eax; mov eax, cr0; and eax, ~0x10000; mov cr0, eax; pop eax; ret; }
}
void _declspec(naked) OpenPageProtect() {  // 恢复 CR0.WP
    __asm { push eax; mov eax, cr0; or eax, 0x10000; mov cr0, eax; pop eax; ret; }
}

void HookNtOpenFile() {
    UCHAR jmp_code[5] = "";
    ULONG ChangeAddr = 3;
    StartAddr = KeServiceDescriptorTable.ServiceTableBase[116];  // NtOpenFile
    ReAddress = StartAddr + ChangeAddr + 5;
    ULONG jmpAddr = (ULONG)NewNtOpenFile - StartAddr - ChangeAddr - 5;
    jmp_code[0] = 0xE9;
    *(ULONG*)&jmp_code[1] = jmpAddr;
    ShutPageProtect();
    RtlCopyMemory(Old_code, (PVOID)(StartAddr + ChangeAddr), 5);
    RtlCopyMemory((PVOID)(StartAddr + ChangeAddr), jmp_code, 5);
    OpenPageProtect();
}

void UnHookNtOpenFile() {
    ShutPageProtect();
    RtlCopyMemory((PVOID)(StartAddr + 3), Old_code, 5);
    OpenPageProtect();
}
```

```text
# DriverEntry 中 HookNtOpenFile(); driver->DriverUnload = DriverUnload;
# 加载后打开任意文件，DebugView 可见 "r0 InlineHook" 与当前进程名
```

## 变体与关联

- [[code-analysis-reverse-windows-rootkit-ssdt-zwenumeratekey-hide-service]]：同为 x86 内核 SSDT 相关 hook，但那张是**改 SSDT 表项指向钩子函数**；本卡是**保留 SSDT 表项、在目标函数体内写 E9 inline patch**，可规避只校验 SSDT 表项是否指向 ntoskrnl 的检测。
- [[code-analysis-reverse-windows-absolute-jump-inline-hook-detour]]：用户态 inline hook 的 7/13 字节绝对跳转与恢复原字节防递归，本卡是 32 位内核空间的 E9 相对跳转实现。
- [[code-analysis-reverse-windows-kisystemcall64-lstar-msr-hook]]、[[code-analysis-reverse-windows-arm64-ssdt-compactoffset-trampoline-hook]]：x64/ARM64 下更现代的系统调用 hook 面，机制与限制不同。
- 变体：把 E9 换成 E8 call（可在钩子返回前继续流程）；把过滤函数换成修改参数/返回值（如重定向文件路径、隐藏文件）；使用 `NtOpenFile` 之外的 `Zw*` 函数索引；用 MDL 映射或 `MmProtectMdlSystemAddress` 等方式写只读页。
- 边界：x64 PatchGuard/KPP/HVCI 会检测或阻止；EPROCESS 偏移与 SSDT 索引随版本变化；覆盖字节必须可重放；多核并发 patch 时需注意指令缓存与原子性（原文未处理）。

## 检测与防御

- 检测：比对 `ntoskrnl` 内存中 `NtOpenFile` 等系统调用入口字节与磁盘文件（发现 E9/E8 patch）；检查函数体内跳转目标是否落在未知驱动模块；监控 `CR0` 写（`mov cr0`）与只读页修改；SSDT/系统调用入口完整性基线；PatchGuard/HVCI 告警。
- 防御：启用 PatchGuard、HVCI、内核代码完整性（KDP）；驱动签名强制与驱动加载白名单；EDR 使用内核回调/直接系统调用并做代码完整性校验；限制管理员权限与 BYOVD 面。
- 响应：发现未知驱动后离线分析其 SSDT 索引、patch 字节与钩子函数，卸载/隔离并重启清除内存 patch。
