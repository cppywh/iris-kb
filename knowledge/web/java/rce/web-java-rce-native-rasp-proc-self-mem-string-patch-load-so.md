---
id: web-java-rce-native-rasp-proc-self-mem-string-patch-load-so
title: 绕过 native RASP：/proc/self/mem 改写 RASP .so 内硬编码 JDK 路径字符串，再写 /tmp/evil.so 用 System.load 执行原生载荷
type: scenario
domain: web
path: web/java/rce
technique: native-rasp-proc-self-mem-string-patch-system-load
aliases:
- RASP 绕过
- libnativerasp.so
- /proc/self/mem 内存补丁
- System.load 加载恶意 so
- Java 原生免杀
- translet 构造器打 RASP
tags:
- java
- rasp
- bypass
- native
- proc-self-mem
- translet
- av-evasion
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V728
  verified_at: '2026-11-14T05:27:21+08:00'
  notes: 已对照原文 Bypassit II 代码核对：Evil Translet 构造器读 /proc/self/maps 定位 /opt/rasp/libnativerasp.so、STRING_OFFSET=0x2029 处用 /proc/self/mem 写 0 截断硬编码 JDK 路径、写 /tmp/evil.so 后 System.load，与原文一致；已把失效的关联链接改为真实卡（RASP 线程上下文绕过）。偏移为原文特定版本值，卡内已注明；PoC 未独立执行
---

## 一句话结论

Java 反序列化/Translet 执行拿到代码执行后，如果目标装有 native RASP（如 `/opt/rasp/libnativerasp.so`），可从 `/proc/self/maps` 定位该 .so 基址、用 `/proc/self/mem` 把其中硬编码的 JDK 路径字符串首字节改成 `\0`（如 `/usr/local/openjdk-8/jre/lib/amd64/` → `/`），破坏其类/路径识别；随后把内嵌的恶意 .so 写到 `/tmp/evil.so` 并通过 `System.load` 加载，在 RASP 拦截点之外执行原生代码。

## 原理

- **RASP 的形态**：Java RASP 常以 native agent/`.so` 注入 JVM，在 `Runtime.exec`、`ProcessBuilder`、`defineClass`、`System.load` 等关键 API 上挂钩并按其内部维护的“受保护类/路径”列表做拦截。列表与预置路径字符串通常硬编码在 .so 的只读数据段。
- **可写性来自同一进程**：`/proc/self/mem` 允许进程读写自己的虚拟内存（包括 .so 的映射页，受页权限限制时可通过已有写权限段或 mprotect 行为差异处理）。攻击者在 JVM 内已有代码执行，就能打开 `/proc/self/maps` 找到目标 .so 的加载基址。
- **字符串首字节清零**：把 `libnativerasp.so` 中硬编码的 JDK 路径前缀（如 `/usr/local/openjdk-8/jre/lib/amd64/`）首字节写为 `\x00` 后，该 C 字符串变为空串/根路径 `/`，依赖它做前缀匹配或路径拼接的判断随之失效，RASP 对后续类加载/原生库加载的识别被削弱。
- **加载自有 .so**：恶意 Translet 类把一段 base64 编码的 ELF .so 写入 `/tmp/evil.so`，再 `System.load("/tmp/evil.so")`。此时 RASP 的 native hook 已被前述字符串补丁影响，恶意 .so 的 `JNI_OnLoad`/构造函数在 JVM 进程内执行任意原生代码（可直接 `system()`/读文件），绕过 Java 层的 API hook。
- **为什么从 Translet 构造器做**：反序列化 TemplatesImpl 触发 `newInstance()` 时会执行恶意类的构造器；在构造器里完成 maps/mem 操作与 `System.load`，无需额外落地 Java 类文件，整个载荷可随反序列化字节码无文件执行（.so 需临时落盘以被 dlopen）。
- **边界**：该手法依赖 RASP 的实现细节（字符串偏移、保护策略、/proc 是否可读、SELinux/容器限制）；偏移 `0x2029` 是原文特定版本 .so 的值，换版本需重新定位字符串。

## 触发条件

- 目标 JVM 存在可执行任意 Java 代码的入口（反序列化 TemplatesImpl/Translet、表达式注入等），且类加载未被完全阻断。
- 目标装有 native RASP，且其 .so 的路径/字符串在进程内存中可被 `/proc/self/mem` 修改（未禁止 /proc 访问、无只读强制）。
- 攻击者能随载荷携带 base64 编码的恶意 .so，并允许在 /tmp 等可写目录落盘后 `System.load`。
- RASP 对 `System.load` 的拦截依赖被补丁影响的判断逻辑，或该 API 本身未被 hook。
- 仅为授权测试/CTF；实际操作会改动目标进程内存并加载原生代码。

## 利用步骤

1. 先确认已有 Java 代码执行（例如提交恶意 TemplatesImpl 字节码），并观察 RASP 是否拦截命令执行/类加载。
2. 在恶意 Translet 构造器中读取 `/proc/self/maps`，按 `/opt/rasp/libnativerasp.so` 找到映射起始地址（基址）。
3. 打开 `/proc/self/mem`，在基址 + 字符串偏移处写入单字节 `0x00`，把硬编码 JDK 路径前缀截断为空/根。
4. 把随载荷携带的 base64 ELF 写入 `/tmp/evil.so`（或其它可写路径）。
5. `System.load("/tmp/evil.so")`，在 `JNI_OnLoad`/构造器里执行原生命令或读取敏感文件。
6. 验证 RASP 不再拦截后续操作；如需继续在 Java 层执行，可在原生代码里直接调用 libc 或反射恢复。

## PoC

```java
public class Evil extends AbstractTranslet implements Serializable {
    static private long STRING_OFFSET = 0x2029L; // 目标 RASP 版本特定
    public Evil() {
        try (RandomAccessFile maps = new RandomAccessFile("/proc/self/maps", "r");
             RandomAccessFile mem  = new RandomAccessFile("/proc/self/mem", "rw")) {
            long base = findBase(maps, "/opt/rasp/libnativerasp.so");
            mem.seek(base + STRING_OFFSET);
            mem.write(new byte[]{0});                    // 截断硬编码路径前缀
            Files.write(Paths.get("/tmp/evil.so"), Base64.getDecoder().decode(EVIL_SO_B64));
            System.load("/tmp/evil.so");                 // 原生载荷执行
        } catch (Exception e) { e.printStackTrace(); }
    }
    // transform(...) 空实现，满足 AbstractTranslet
}
```

说明：结构复现的通用 payload，RASP 路径、字符串偏移与 .so 载荷按目标版本调整；仅用于授权测试，不执行。

## 变体与关联

- 变体：不写 `/proc/self/mem` 时，可用 `sun.misc.Unsafe`/JNI/反射改内存，或用 agent 在类加载前改写 RASP 的配置；也可直接 patch 拦截函数的跳转指令。
- 变体：恶意 .so 可只做一件事（读 flag/反弹 shell/禁用 hook），也可作为后续 Java 层绕过的原生桥。
- 变体：RASP 若校验自身完整性（文件哈希/内存段校验），单字节补丁可能被检测；可改为运行时 hook RASP 的检测函数或卸载其 agent。
- 关联：[[web-java-classloader-fileless-agent-memshell-jvmti-can-redefine-patch]]（JVM TI/agent 无文件注入）；[[web-java-deserialization-templatesimpl-lastservicedrequest-filter-memshell]]（TemplatesImpl 静态块/构造器执行上下文）；[[web-java-rce-rasp-http-thread-context-new-thread-bypass]]（Java 层 RASP 线程上下文绕过）。
- 边界：只读映射、`/proc` 被隐藏、`System.load` 被策略禁止、RASP 使用内核态/EDR 联动拦截时失效；偏移硬编码不可跨版本复用。

## 检测与防御

- **RASP 加固**：校验自身 .so 的内存完整性/哈希与关键字符串；把路径/规则放加密配置而非明文常量；对 `/proc/self/mem` 的打开与写入做监控。
- **进程防护**：限制应用对 `/proc/self/mem`、`/tmp` 可执行落盘的访问；启用 noexec 挂载 /tmp（会影响 dlopen 某些场景）、SELinux/AppArmor 限制。
- **检测**：JVM 进程读取 `/proc/self/maps` 后紧接打开 `/proc/self/mem` 写入；`System.load`/`dlopen` 加载 /tmp 下新出现的 .so；RASP 自身映射页出现异常写入（内存完整性告警）。
- **纵深**：把敏感操作放到独立进程/沙箱并限制其文件与网络权限，避免单点 JVM 代码执行直接等于主机命令执行。
