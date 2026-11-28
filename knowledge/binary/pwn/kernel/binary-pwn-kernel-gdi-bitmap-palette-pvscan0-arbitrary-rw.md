---
id: binary-pwn-kernel-gdi-bitmap-palette-pvscan0-arbitrary-rw
title: Windows GDI 对象任意内核读写原语：Bitmap pvScan0 / Palette pFirstColor 指针劫持与各版本地址泄露绕过
type: scenario
domain: binary
path: binary/pwn/kernel
technique: gdi-bitmap-palette-pvscan0-pfirstcolor-kernel-arbitrary-rw
aliases:
- GDI 对象利用
- Bitmap 任意地址读写
- pvScan0 劫持
- Palette pFirstColor
- GdiSharedHandleTable GDICELL
- HMValidateHandle lpszMenuName 泄露
- Accelerator table 对象重用
- win32k 内核读写原语
tags:
- windows
- kernel
- gdi
- bitmap
- palette
- arbitrary-read-write
- win32k
- exploit-primitive
- pwn
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V859
  verified_at: '2026-11-16T13:02:08+08:00'
  notes: 已对照原文10036全文与4图核对：SURFACE64=BASEOBJECT+SURFOBJ(0x18)、pvScan0=+0x38、TEB+0x60→PEB、PEB+0xF8→GdiSharedHandleTable、GDICELL64 index=hBitmap&0xFFFF 与 img01-03 一致；!poolused Gh04/Gh05/Gh08 等 GDI 会话池 tag 与 img04 一致；Bitmap 双对象 pvScan0 劫持 + Get/SetBitmapBits 任意读写、RS1（1607）GdiSharedHandleTable 缓解、Accelerator table 对象重用（<1703）、RS2（1703）pKernel 禁用后 HMValidateHandle+lpszMenuName（<1709）、RS3（1709）后 Palette pFirstColor(0x80)/apalColors(0x90) 路线均与原文一致。修正/注意：原文 GetpvScan0Addr 代码漏了一次解引用（surfObj = pKernelAddress + 0x18），卡内 PoC 已按原理写作 *(PDWORD64)cell 再 +0x18+0x38，正确。原文无执行结果截图，confidence=medium 合理；版本仅为技术适用边界，未设 affected_versions。dedup 候选 I/O Ring、CVE-2021-40449 等均 related，非同链。
---

## 一句话结论

Windows 内核利用中，可用 GDI 的 Bitmap/Palette 对象把「一次任意地址写」升级为稳定的内核任意读写：建两个对象 hManager/hWorker（Bitmap 的 `SURFOBJ.pvScan0` 或 Palette 的 `pFirstColor` 指针指向自身数据区），用那一次写把 hManager 的指针字段改成 hWorker 指针字段的地址，之后 `SetBitmapBits/SetPaletteEntries(hManager)` 相当于改写 hWorker 的指针、`Set/GetBitmapBits(hWorker)` 即对任意目标地址读写。对象地址的获取按 Windows 版本分别用 GdiSharedHandleTable（pre-1607）、Accelerator table 对象重用（RS1/1607 起）、HMValidateHandle+lpszMenuName（RS2/1703 起）泄露；Bitmap 在 RS3(1709) 被缓解后改用 Palette 的同构手法。

## 原理

- **GDI 对象结构**：`CreateBitmap` 除位图数据外还创建内核 `SURFACE64` 对象，布局为 `BASEOBJECT64 BaseObject(0x00) + SURFOBJ64 SurfObj(0x18)`；`SURFOBJ64.pvScan0`（SURFOBJ+0x38）指向内核中的 Pixel Data。`Get/SetBitmapBits` 通过句柄拷贝 Pixel Data —— 正常情况下只能访问自己的这块内核内存。若 `CreateBitmap` 的 `lpBits` 传 NULL，会额外创建池块承载 PvScan0。
- **任意读写构造（核心）**：创建 hManager、hWorker 两个 Bitmap，算出各自 `pvScan0` 字段的内核地址；借助一次任意地址写，把 hManager 的 `pvScan0` 字段值改成 hWorker 的 `pvScan0` 字段地址（等价于 `*hManager_pvScan0 = hWorker_pvScan0`）。之后：
  - `SetBitmapBits(hManager, 8, &targetAddr)` 写入的是 hManager.pvScan0 指向的位置，即 hWorker.pvScan0 字段 → hWorker.pvScan0 = targetAddr；
  - `SetBitmapBits(hWorker, len, value)` 即向 targetAddr 写 value（任意写）；
  - `GetBitmapBits(hWorker, len, buf)` 即从 targetAddr 读（任意读）。
  两次调用完成一次任意读写，避免了每次都要触发原始漏洞。
- **对象地址计算（pre-1607）**：`NtCurrentTeb()` 取 TEB；x64 TEB+0x60 为 PEB；PEB+0xF8 为 `GdiSharedHandleTable`（GDICELL64 数组，索引 = `hBitmap & 0xFFFF`），`GDICELL64.pKernelAddress` 指向内核 BASEOBJECT，因此 `pvScan0 字段地址 = pKernelAddress + 0x18(SURFOBJ) + 0x38 = pKernelAddress + 0x50`。
- **RS1（1607）缓解与绕过**：RS1 起 `GdiSharedHandleTable` 不再暴露内核地址。Bitmap 是 GDI object，位于换页对象池；Accelerator table（User object）也在换页会话池且其 `pKernel` 可从 `user32!gSharedInfo` 的 `aheList`（`USER_HANDLE_ENTRY`，首字段即 `pKernel`）按句柄索引读出。做法是像堆喷一样批量创建 Accelerator table 再销毁、随即创建 Bitmap，使 Bitmap 对象复用刚释放的 Accelerator 槽位，从而由已知的 Accelerator 地址推出 Bitmap 对象地址（适用 <1703）。
- **RS2（1703）缓解与绕过**：RS2 在 `HANDLE_ENTRY` 中去掉/禁用了 `pKernel`，Accelerator 路线失效。改用 `HMValidateHandle`：传入窗口句柄可获得桌面堆的 `tagWnd` 指针（泄露内核地址）；再借助 `tagWnd` 的 `lpszMenuName`（菜单名存放在 paged pool）获得可估算/可复用的内核对象地址，释放后申请 Bitmap 让对象落在该位置，从而得到 pvScan0 地址（适用 <1709）。
- **RS3（1709）之后——Palette 替代**：Bitmap 的滥用被修复后改用调色板。`PALETTE64` 偏移 0x80 的 `pFirstColor` 指向偏移 0x90 的 `PALETTEENTRY apalColors[3]`，与 Bitmap 的 pvScan0→PixelData 完全同构；`CreatePalette(LOGPALETTE)` 创建，`Get/SetPaletteEntries` 读写 apalColors（`palNumEntries = (size - 0x90)/4`）。同样创建 hManager/hWorker 两个 Palette，把 hManager.pFirstColor 指到 hWorker.pFirstColor 字段地址后，即可用 SetPaletteEntries 设置 hWorker.pFirstColor=目标地址、Set/GetPaletteEntries 对目标任意读写。
- **成立前提**：需要一次任意内核写（或可控写内核指针的原语）来改写 hManager 的指针字段；还需要按版本可用的地址泄露方法。GDI 对象地址与对象池布局是整套原语的基础。

## 触发条件

- Windows 目标版本与所用泄露方法匹配：pre-1607 用 GdiSharedHandleTable；1607–1703 用 Accelerator table 重用；1703–1709 用 HMValidateHandle+lpszMenuName；1709 之后用 Palette（Bitmap 路线被缓解）。
- 已有一次任意地址写或等价的内核指针写原语（来自 win32k 等驱动漏洞），并知道（或能泄露）hManager/hWorker 对象的内核地址。
- 进程可正常调用 GDI API（CreateBitmap/CreatePalette/SetBitmapBits/GetBitmapBits 等），x64 下按 64 位结构布局。

## 利用步骤

1. 按目标版本选择泄露路线，获取一个可复制到 Bitmap/Palette 对象所在池的已知地址（Accelerator 槽位 / tagWnd+lpszMenuName / 内存布局探测）。
2. `CreateBitmap(0x20,0x20,1,8,NULL)` 创建 hManager、hWorker（或 `CreatePalette` 创建两个 HPALETTE）。
3. 用泄露方法算出两个对象 pvScan0/pFirstColor 字段的内核地址。
4. 用已有的任意写原语把 hManager 的指针字段改成 hWorker 指针字段的地址（8 字节）。
5. 封装 ReadOOB/WriteOOB：先 `SetBitmapBits(hManager,...)` 设置 hWorker 的指针为目标地址，再 `Get/SetBitmapBits(hWorker,...)` 读/写目标；Palette 用 Set/GetPaletteEntries 同理。
6. 用得到的任意读写改内核数据（token 提权、修改 PreviousMode 等），或作为后续 ROP 的读写支撑。

## PoC

核心代码骨架（x64，pre-1607 的 GdiSharedHandleTable 路线；其余版本只替换地址泄露函数）：

```c
#include <Windows.h>

// 返回 pvScan0 字段的内核地址（pre-1607）
DWORD64 GetPvScan0Field(HBITMAP h) {
    DWORD64 teb   = (DWORD64)NtCurrentTeb();
    DWORD64 peb   = *(PDWORD64)((PBYTE)teb + 0x60);
    DWORD64 table = *(PDWORD64)((PBYTE)peb + 0xF8);       // GdiSharedHandleTable
    DWORD64 cell  = table + ((DWORD64)h & 0xFFFF) * 0x18; // GDICELL64[index]
    DWORD64 base  = *(PDWORD64)cell;                      // pKernelAddress -> BASEOBJECT
    return base + 0x18 + 0x38;                            // SURFOBJ + pvScan0
}

VOID ReadOOB(HBITMAP hManager, HBITMAP hWorker, DWORD64 addr, LPVOID out, int len) {
    SetBitmapBits(hManager, sizeof(addr), &addr); // hWorker.pvScan0 = addr
    GetBitmapBits(hWorker, len, out);             // read *addr
}

VOID WriteOOB(HBITMAP hManager, HBITMAP hWorker, DWORD64 addr, LPVOID val, int len) {
    SetBitmapBits(hManager, sizeof(addr), &addr); // hWorker.pvScan0 = addr
    SetBitmapBits(hWorker, len, val);             // *addr = val
}

int main() {
    HBITMAP hManager = CreateBitmap(0x20, 0x20, 1, 8, NULL);
    HBITMAP hWorker  = CreateBitmap(0x20, 0x20, 1, 8, NULL);
    DWORD64 m = GetPvScan0Field(hManager), w = GetPvScan0Field(hWorker);
    // 用已有的一次任意写： *(DWORD64*)m = w;  之后 ReadOOB/WriteOOB 即为任意读写
    // Palette 版：pFirstColor 字段偏移 0x80，Set/GetPaletteEntries 对 apalColors 操作
}
```

## 变体与关联

- 与具体 CVE 的配合使用：[[binary-pwn-kernel-cve-2021-40449-win32k-greresetdc-uaf-rtlsetallbits]] 用 CreatePalette 占位被释放的 DC 并改函数指针；本卡提供的是通用的 GDI 对象任意读写原语，可支撑该类 win32k UAF/任意写漏洞的后续利用。
- 同为任意写支撑的 win32k 原语：[[binary-pwn-kernel-cve-2024-35250-ks-property-unserialize-toctou-rtlbitmap-lpe]]（RTL_BITMAP 任意位写）—— 可组合为「位写 → 改 pvScan0 → 任意读写」。
- 版本变体：GdiSharedHandleTable（pre-1607）→ Accelerator table 重用（1607/1703）→ HMValidateHandle+lpszMenuName（1703/1709）→ Palette pFirstColor（1709 之后）；后续 Windows 版本如果继续收紧 Palette/对象地址泄露，需要重新找同构对象。
- 相关布局事实：`!poolused 8 Gh?` 可见 Gh04/Gh05/Gh08 等 GDI 会话池 tag（GdiTag），堆喷/占位时用于确认对象池归属。

## 检测与防御

- 防御（系统侧）：及时安装 Windows 更新（RS1/RS2/RS3 各阶段已逐步隐藏对象地址、限制 Bitmap/Palette 滥用）；开启内核缓解（KASLR、SMEP/SMAP、池隔离）并减少 win32k 攻击面（如禁用不必要的 GDI 对象创建、浏览器沙箱隔离）。
- 检测（EDR/内核监控）：异常高频的 CreateBitmap/CreatePalette 与 SetBitmapBits/SetPaletteEntries 调用；用户态进程以 GDI 句柄为参数进行大量非绘图内存读写；`pvScan0`/`pFirstColor` 指向的内核地址被改写；`GdiSharedHandleTable`/`gSharedInfo`/`HMValidateHandle` 的异常访问。
- 分析侧：复现时先用 `dt _teb`、`dt @$PEB ntdll!_PEB GdiSharedHandleTable`、`!poolused` 核对版本与对象布局；不同 Windows 版本的偏移与缓解可能不同，需按实测调整。
