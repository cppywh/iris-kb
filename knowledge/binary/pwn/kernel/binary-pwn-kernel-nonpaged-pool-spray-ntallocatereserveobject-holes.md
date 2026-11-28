---
id: binary-pwn-kernel-nonpaged-pool-spray-ntallocatereserveobject-holes
title: NtAllocateReserveObject 非分页池堆喷：IoCompletionReserve 0x60 块布局与间隔释放挖洞
type: scenario
domain: binary
path: binary/pwn/kernel
technique: ntallocatereserveobject-nonpaged-pool-spray-holes
aliases:
- 非分页池堆喷
- IoCompletionReserve 堆喷
- NtAllocateReserveObject 池风水
- 挖洞 填洞 假对象
- NonPagedPool spray
tags:
- pwn
- kernel
- windows
- pool-spray
- nonpaged-pool
- io-completion-reserve
- heap-grooming
- uaf
- hevd
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V745
  verified_at: '2026-11-14T09:28:22+08:00'
  notes: 已对照原文核对：spray_pool 按 1/4 defrag、3/4 顺序分配，NtAllocateReserveObject(handle,NULL,1) 分配 IoCompletionReserve，顺序批奇数索引 CloseHandle 挖洞，再用 0x58 字节假对象（首 4 字节 payload 地址）填洞，均与原文一致；PoC 未在本机执行，对象尺寸与命中率需按 Windows 版本实测。
---

## 一句话结论

Windows 非分页池利用中，可用未文档化的 `NtAllocateReserveObject(hObject, NULL, 1)` 批量分配约 0x60 字节的 IoCompletionReserve 对象作为「同尺寸占位块」：先按 1/4 碎片整理、3/4 顺序分配铺满池子，再把顺序批中每隔一个的句柄 `CloseHandle` 制造空洞；随后分配目标 UAF 对象落入空洞、释放后再用假对象批量填洞，可显著提高同尺寸对象落到目标槽位的概率。

## 原理

- Windows 非分页池（NonPagedPool）分配器对同尺寸块按池页/空闲链管理，释放的块会被后续同尺寸分配复用，但复用顺序受池页碎片、CPU 池（per-processor pool）与分配大小影响；直接「free 后马上 alloc 假对象」成功概率不稳定。
- `NtAllocateReserveObject` 是 ntdll 暴露的未文档化系统调用封装，对象类型参数传 1 时分配 IoCompletionReserve（IoReserveObject）内核对象，其非分页池块约为 0x60 字节，正好与 0x58 字节的驱动对象（如 HEVD `USE_AFTER_FREE`/`FAKE_OBJECT`，加池头后同尺寸）匹配。
- 喷喷策略：`spray_pool(objects_n)` 将 25% 的对象用于碎片整理（defrag）、75% 用于顺序分配。先大量分配使池子被同尺寸块铺满、把碎片「熨平」；顺序分配得到的块在地址上更可能连续。
- 挖洞：对顺序批次中索引为奇数的句柄调用 `CloseHandle`，每隔一个释放一个，形成一串等间距空洞；被释放句柄置 NULL 便于后续统计。
- 填洞：目标驱动先通过 IOCTL 分配 UAF 对象（大概率落入某个空洞），再 free；随后循环调用分配假对象的 IOCTL（每次内容为「首 4 字节 = payload 地址」的 0x58 字节缓冲），这些同尺寸分配会优先复用刚挖出的空洞，从而有较高概率覆盖 UAF 槽位。
- 为什么提高成功率：挖洞把「随机复用」变成「定向空位」——空洞数量与假对象分配次数同阶，且空洞彼此隔离（相邻偶数块仍在占用），分配器不会因合并而打乱布局；相比纯随机喷，命中目标槽位的概率大幅提升。
- 防御视角：该技术本身是通用的内核池布局原语，不依赖具体漏洞；它把「堆喷」从概率游戏变成可重复的堆风水步骤。

## 触发条件

- 攻击者能在用户态调用 ntdll 的 `NtAllocateReserveObject`（普通用户即可；通过 `GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAllocateReserveObject")` 获取地址）。
- 目标分配的对象尺寸与非分页池约 0x60 块匹配（含池头后的实际块大小），且驱动漏洞路径允许同尺寸分配（如 HEVD UAF 的 FakeObject）。
- 目标 NonPagedPool 未因池配额/版本差异拒绝大量 IoCompletionReserve 分配；Windows 版本不同对象大小可能变化，需实测确认。
- 目标驱动的释放块确实回到非分页池空闲链，且没有被快速路径（lookaside 等）独占。

## 利用步骤

1. 在 ntdll 中解析 `NtAllocateReserveObject` 地址，声明 `typedef NTSTATUS(WINAPI*)(PHANDLE, POBJECT_ATTRIBUTES, DWORD)`。
2. 选择总对象数 N，按 `defrag_n = N/4`、`seq_n = N - defrag_n` 分配两批；每批保存返回句柄。
3. 关闭顺序批中索引为奇数的句柄，制造 `seq_n/2` 个 0x60 空洞。
4. 通过漏洞驱动分配目标对象（UAF 对象），再释放它；此时目标槽位位于空洞之一。
5. 构造假对象缓冲（0x58 字节，首 4/8 字节为 payload 地址），循环发送分配假对象的 IOCTL，数量约为空洞数，填满空洞并覆盖目标槽位。
6. 触发 UAF 使用路径，执行 payload；若未命中可调整 N、重复喷喷-挖洞-填洞流程。

## PoC

```cpp
typedef NTSTATUS(WINAPI* _NtAllocateReserveObject)(OUT PHANDLE, IN PVOID, IN DWORD);

auto NtAllocateReserveObject = (_NtAllocateReserveObject)
    GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAllocateReserveObject");

std::pair<std::vector<HANDLE>, std::vector<HANDLE>> spray_pool(int n) {
    int defrag_n = (int)(0.25 * n), seq_n = n - defrag_n;
    std::vector<HANDLE> defrag, seq;
    for (int i = 0; i < defrag_n; i++) { HANDLE h = 0; NtAllocateReserveObject(&h, NULL, 1); defrag.push_back(h); }
    for (int i = 0; i < seq_n;    i++) { HANDLE h = 0; NtAllocateReserveObject(&h, NULL, 1); seq.push_back(h); }
    return {defrag, seq};
}

auto handles = spray_pool(poolAllocs);
for (int i = 0; i < (int)handles.second.size(); i++)
    if (i % 2) { CloseHandle(handles.second[i]); handles.second[i] = NULL; }  // 挖洞

// 分配 UAF 对象 -> free -> 用 0x58 假对象填洞 -> 触发 use
```

说明：PoC 摘自原文 `spray_pool` 结构，未在本机执行；对象大小与命中率需按目标 Windows 版本和驱动实测调整。

## 变体与关联

- 变体：其他能分配固定尺寸非分页池对象的 API/对象（事件、信号量、管道属性、IoCompletion 等）也可充当占位块；尺寸匹配是首要条件。
- 变体：分页池对应手法见 WNF 分页池喷射与挖洞；页级利用可用连续页分配（如 packet ring）做页风水。
- 关联：[[binary-pwn-kernel-hevd-nonpaged-pool-uaf-fake-object-callback]]（本卡的直接使用场景：HEVD UAF 的 FakeObject 填洞）、[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]（分页池同类挖洞思路）、[[binary-pwn-kernel-cve-2019-0708-bluekeep-ms-t120-uaf-nonpaged-pool-rce]]（非分页池喷喷伪造通道结构的实战）、[[binary-pwn-kernel-kvas-nonpaged-pool-executable-shellcode-rop]]（非分页池可执行内存的另一用法）。
- 边界：目标系统池配额紧张、对象尺寸不匹配、驱动使用 lookaside 快速链或不同池类型（PagedPool/SessionPool）时，需改用对应尺寸与池类别的占位对象。

## 检测与防御

- 检测：短时间内大量 `NtAllocateReserveObject` 调用与句柄创建；随后出现间隔性 `CloseHandle` 与同尺寸内核池分配尖峰；进程持有大量 IoCompletionReserve 句柄（可用于堆喷）。
- 防御：对驱动分配路径使用类型隔离池（Lookaside/segment heap）降低同尺寸复用的确定性；启用池配额与句柄审计；监控异常的大量句柄创建/关闭模式；内核缓解（SMEP/SMAP/KASLR/HVCI）降低后续利用成功率。
