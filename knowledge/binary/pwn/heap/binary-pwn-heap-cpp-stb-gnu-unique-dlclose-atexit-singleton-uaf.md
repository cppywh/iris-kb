---
id: binary-pwn-heap-cpp-stb-gnu-unique-dlclose-atexit-singleton-uaf
title: C++ 插件 STB_GNU_UNIQUE 单例 + dlclose：atexit 析构别家 .so 中的 static 单例，vector 数据指针未清空导致函数指针 UAF
type: scenario
domain: binary
path: binary/pwn/heap
technique: stb-gnu-unique-dlclose-atexit-static-destructor-uaf
aliases:
- STB_GNU_UNIQUE
- GNU unique symbol
- dlclose atexit 析构
- inline static 单例 UAF
- GCC Bug 66830
- 插件卸载单例 UAF
- Hitori
tags:
- cpp
- gcc
- glibc
- ld-so
- dlopen
- dlclose
- atexit
- singleton
- uaf
- vtable
- plugin
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:27:49+08:00'
  notes: 已对照原文 Hitori 核对：GCC inline static 单例产生 STB_GNU_UNIQUE、无视 RTLD_LOCAL 且仅新定义时才 NODELETE、atexit 析构别家 .so 单例、vector data 指针不清零形成 UAF、clang 无此问题，均与原文一致；插件加载/卸载顺序（cutting_edge→mtxx→卸 mtxx→cloudy_clear→卸→extremely_accessible）与原文一致；原文未给出完整 exploit，利用需自行完成泄露与伪造，卡内已注明。原文未标记版本。PoC 未执行
---

## 一句话结论

在 GCC 编译的 C++ 插件系统里，头文件中的 `static X& GetInstance(){ static X inst; return inst; }` 会生成 `STB_GNU_UNIQUE` 符号：它无视 `RTLD_LOCAL` 在整个 link-map namespace 内绑定到第一个实例，而 ld.so 只有当某个 .so 自身**定义**了新的 GNU_UNIQUE 符号时才把它设为 NODELETE；通过精心安排插件的加载/卸载顺序，可以让某个可被卸载的插件在自己的 atexit 列表中注册对“别家 .so 中单例”的析构，卸载时析构该单例（其 `std::vector` 数据指针在析构后不清零），其他插件随后再使用该单例即触发 UAF，最终劫持其中的函数指针/vtable。

## 原理

- **STB_GNU_UNIQUE 的绑定语义**：GCC 对头文件里的 inline static 局部变量单例发出 `STB_GNU_UNIQUE` 绑定。ld.so 在加载时会把同名 GNU_UNIQUE 符号强制绑定到整个 namespace 中第一次出现的实例，即使各 .so 以 `RTLD_LOCAL` 加载；这保证“跨 .so 只有一个单例”，但也意味着一个 .so 可以使用位于另一个 .so 中的对象。
- **NODELETE 的判定漏洞**：ld.so 只有当正在加载的 .so 中出现了**新的** GNU_UNIQUE 符号定义时，才把该 .so 标记为 NODELETE。若某个插件只引用（不新定义）GNU_UNIQUE 符号，它仍然可以是可卸载的；卸载时会执行该 .so 注册的 atexit handler，从而析构在该 .so 内初始化的 static 对象——即使该 static 对象实际被 GNU_UNIQUE 解析到了别的 .so 地址。
- **析构不彻底**：`std::vector<std::unique_ptr<T>>` 析构时会销毁元素（unique_ptr 清零），但 vector 自身的 data pointer/容量等字段不保证清零；对象内存被后续复用后，旧指针仍在，形成悬空引用。
- **利用路径**：插件 A 定义单例（例如 `EdgeDetector`，内含函数指针数组 vector）；插件 B 在“可卸载”状态下调用 `GetInstance()`，使单例构造/析构注册进 B 的 atexit；卸载 B 触发单例析构；再让插件 A（或 C）使用该单例，读到已释放的 vector 数据/函数指针，换成伪造 vtable 与栈迁移 gadget 即可 ROP。
- **为什么 clang 没有**：该问题依赖 GCC + glibc 的 GNU_UNIQUE 设计；clang/LLVM 编译通常不产生相同符号绑定，因此 bug 消失，fuzz 时需用 GCC 工具链。

## 触发条件

- 目标为 GCC 编译的 C++ 插件系统，使用 `dlopen`/`dlclose` + `RTLD_LOCAL` 动态加载插件。
- 插件头文件中使用 `inline static` 局部静态单例（`static X inst; return inst;`），生成/引用 `STB_GNU_UNIQUE` 符号。
- 插件之间共享同名单例符号，且某些插件只引用不定义（因此可被真正卸载）。
- 攻击者能控制插件加载/卸载顺序（或诱导程序按可控顺序加载），并能提供/替换插件（上传、路径、配置）。
- 目标 glibc/ld.so 存在 GNU_UNIQUE 的 NODELETE 判定行为（GCC Bug 66830 描述的设计选择）。

## 利用步骤

1. 枚举插件与头文件单例：用 `readelf -s`/`nm` 查看各 .so 的 `STB_GNU_UNIQUE` 符号，标出“定义者”和“仅引用者”。
2. 设计加载/卸载顺序，使目标单例在某个可卸载插件中完成构造与 atexit 注册，而对象内存属于另一个仍加载的插件。示例顺序：load `cutting_edge` → load `mtxx` → unload `mtxx` → load `cloudy_clear` → unload `cloudy_clear` → load `extremely_accessible`。
3. 在 `extremely_accessible` 中调用单例 `GetInstance()`，使其触发构造并把析构注册到该插件 atexit（此时单例地址仍解析到 `cutting_edge`）。
4. 卸载 `extremely_accessible`：运行 atexit，析构该单例，释放其内部 vector/对象。
5. 再次使用 `cutting_edge` 的单例（例如应用插件功能），触发对已释放 vector 数据/函数指针的访问。
6. 用泄露的堆/库地址在释放内存上布置伪造 vtable/函数指针与栈迁移 gadget，控制 RIP 并 ROP 读取 flag。

## PoC

```bash
# 查看 GNU_UNIQUE 符号（示意）
readelf -Ws libcutting_edge.so | grep -i UNIQUE
readelf -Ws libextremely_accessible.so | grep -i UNIQUE
```

```cpp
// 头文件中的单例（GCC 生成 STB_GNU_UNIQUE）
class EdgeDetector {
public:
    static EdgeDetector& GetInstance() { static EdgeDetector inst; return inst; }
private:
    std::vector<std::unique_ptr<EdgeDetectorAlgo>> algos_;  // 析构后 data 指针不清零
};
```

说明：结构复现与关键步骤示意，插件名/顺序/利用布局按目标调整；仅用于授权测试，不执行。

## 变体与关联

- 变体：不只 vector，任何析构后不清零成员的容器/对象（map、string 的 SSO 指针、回调表）都可形成同类 UAF。
- 变体：若目标使用 `RTLD_NODELETE`/`-Wl,-z,nodelete` 或静态链接，单例不会随 dlclose 析构，本链失效。
- 变体：也可用 `__cxa_atexit`、`__attribute__((destructor))` 或全局对象析构制造跨 .so 生命周期问题。
- 关联：[[binary-pwn-heap-custom-manager-array-overflow-next-pointer-stack-chunk-orw]]（用户态堆上函数指针劫持与栈迁移）；[[binary-pwn-heap-fsop-house-of-some-arbitrary-read-write]]（另一类堆原语到任意读写）。
- 边界：glibc 版本改动、插件全量 NODELETE、单例定义与引用关系不同、无卸载入口时不可用；原文未给出完整 exploit，利用需自行完成泄露与伪造。

## 检测与防御

- **插件生命周期**：避免用 `dlclose` 卸载含 static/单例析构的 C++ 插件；对插件统一加 `RTLD_NODELETE` 或把公共单例移到主程序/独立基础库。
- **编译与符号**：用 `-fno-gnu-unique`（GCC）或改用显式导出/弱符号避免跨 .so 唯一绑定；对插件 ABI 做版本与符号检查。
- **设计**：单例析构后显式清空成员/使用 `std::shared_ptr` 管理生命周期；插件卸载前注销所有回调与 atexit。
- **检测**：`dlclose` 后仍有代码访问该插件符号、`STB_GNU_UNIQUE` 符号跨 .so 解析、插件卸载/加载顺序异常；堆 UAF 的 ASAN/KFENCE 告警与崩溃栈中出现已卸载模块地址。
- **响应**：隔离进程，保留崩溃转储与插件加载记录，检查是否有被替换/未签名的插件。
