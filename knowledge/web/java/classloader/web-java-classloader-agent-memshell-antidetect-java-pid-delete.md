---
id: web-java-classloader-agent-memshell-antidetect-java-pid-delete
title: Agent 内存马反查杀——注入后删除 /tmp/.java_pid<pid> 阻断后续 Attach API 查杀与再注入
type: scenario
domain: web
path: web/java/classloader
technique: java-agent-memshell-antidetect-attach-socket-delete
aliases:
- 内存马防检测
- 冰蝎防检测
- 删除 java_pid
- 阻断 javaagent attach
- antiAgent
- Attach socket 删除
tags:
- java
- memshell
- agent
- attach
- anti-forensics
- defense-evasion
- tomcat
- linux
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V839
  verified_at: '2026-11-16T01:48:00+08:00'
  notes: 已对照原文全文与61张本地图核对：img/29/31 冰蝎界面防检测复选框说明（避免目标JVM被注入、避免内存查杀插件注入、容器重启前内存马无法再次注入），img/37 doAgentShell 中 os.name 排除 windows/winnt 且含 linux 且 antiAgent 时 new File('/tmp/.java_pid'+getCurrentPID()).delete()，均与卡一致；Attach 依赖 .attach_pid/.java_pid、SA attach 为另一套机制亦与原文一致。修正：无（仅确认）。原文未标注组件版本，未设 affected_versions；删除后 attach 失败效果未实测，PoC 未本机复跑
---

## 一句话结论

在 Linux 目标上完成 Java Agent 型内存马注入后，删除 Attach 机制依赖的 Unix domain socket 文件 `/tmp/.java_pid<pid>`，可让后续 `VirtualMachine.attach`/`loadAgent` 及依赖 Attach 的 jcmd、Arthas、javaagent 扫描器等无法再连接目标 JVM，从而阻断这一类查杀与再注入手段；已在内存中的 Agent 与字节码修改不受影响（Windows 的 Attach 使用命名管道，不适用此删除方式）。

## 原理

- **Attach 机制依赖 socket 文件**：外部进程要 attach 目标 JVM 时，先创建 `/tmp/.attach_pid<pid>` 并发送 `SIGQUIT`；目标 JVM 的 Signal Dispatcher 启动 Attach Listener 线程，Attach Listener 绑定 Unix domain socket `/tmp/.java_pid<pid>` 并监听，外部进程通过这个路径与 JVM 通信并执行 `loadAgent` 等命令。
- **删除路径即切断新连接**：`/tmp/.java_pid<pid>` 被删除后，外部 attach 客户端按原路径 `connect` 会失败，新的 `loadAgent` 无法发送；而已经注入的 Agent、已经 `redefineClasses`/`retransformClasses` 的字节码仍留在 JVM 内存里，内存马继续工作。
- **冰蝎的实际实现**：冰蝎 3 内存马对话框中的「防检测」复选框即该技术。注入器 `doAgentShell` 在 `loadAgent` 成功后，若 `os.name` 含 linux 且勾选防检测，执行 `new File("/tmp/.java_pid" + getCurrentPID()).delete()`；Windows 分支不执行（命名管道不适用）。作者描述其效果为：避免目标 JVM 被注入、避免内存查杀插件注入，容器重启前内存马也无法再次注入。
- **对抗范围**：依赖 Attach API 的 javaagent 型查杀与取证（Arthas/Copagent、自写 transformer 扫描器、`jcmd`/`jstack`/`jmap` 等）都会受影响；但 sa-jdi/HSDB 使用另一套 attach 机制读取 JVM 内存，堆 dump、core dump 等也不依赖该 socket，仍是可用的检测路径。
- **时序与生命周期**：必须在 agent 加载完成后再删除；删除前已建立连接的检测工具不受影响；JVM/容器重启后 socket 会重新创建，防护失效，需要重新注入并再次删除（或在启动阶段就阻止 attach）。

## 触发条件

- 目标为 Linux（或 Unix）JVM，且未设置 `-XX:+DisableAttachMechanism`，`/tmp` 对目标 JVM 用户可写；
- 攻击者已具备一次代码执行能力并成功完成 Agent 注入（JSP 马、反序列化、Behinder 内存马插件等）；
- 查杀/取证方依赖 Attach API 加载 javaagent 或使用基于 Attach 的工具，而非 sa-jdi/heap dump；
- Windows 目标不适用该删除手法。

## 利用步骤

1. 按常规方式注入 Agent：上传或内存释放 agent.jar → `VirtualMachine.attach(pid)` → `loadAgent(path)` → `detach`，确认内存马可访问。
2. 在注入器或 `agentmain` 中取得目标 JVM 的 pid 与 `os.name`。
3. Linux 分支删除 `/tmp/.java_pid<pid>`；必要时同时清理残留的 `/tmp/.attach_pid<pid>`。
4. 验证：在目标主机执行 `jcmd <pid> GC.class_histogram`、`jstack <pid>` 或运行 Arthas attach，应因 socket 不存在而失败；同时访问内存马 URL 仍正常执行命令。
5. 注意时间窗：删除前已 attach 的工具仍可操作；JVM 重启后防护失效，需要重新注入并删除。

## PoC

```java
// 注入完成后执行（注入器或 agentmain 内均可）
String os = System.getProperty("os.name").toLowerCase();
long pid = ProcessHandle.current().pid(); // JDK9+；JDK8 用 ManagementFactory.getRuntimeMXBean().getName().split("@")[0]
if (os.contains("linux")) {
    new java.io.File("/tmp/.java_pid" + pid).delete();
}
```

冰蝎实现等价于（`antiAgent` 为真且系统为 Linux 时）：

```java
String fileName = "/tmp/.java_pid" + getCurrentPID();
new File(fileName).delete();
```

原文未给出该删除操作的实测 attach 失败截图，效果依据冰蝎源码与 Attach 机制推断。

## 变体与关联

- **变体**：删除 socket 与 NoFile Agent、内存马自身再注入能力组合，减少磁盘与 attach 痕迹；也有工具通过阻断 `ClassFileTransformer` 类加载实现反查杀（周瑜内存马），但原文指出对「新加载的 transformer」存在时间窗，只能破坏已加载的 RASP，不能阻止新的 javaagent 查杀。
- **关联卡片**：`web-java-classloader-attach-api-jvmti-agent-memory-shell`（Attach 机制与 `.java_pid` 痕迹的完整说明）、`web-java-classloader-agent-jvmtienv-chain-order-cached-classfile`（redefine/retransform 的检测可见性）、`defense-detection-sajdi-classdump-memshell-bytecode`（不依赖 Attach socket 的 sa-jdi 查杀路径）、`pentest-lateral-movement-java-attach-socket-container-injection`（容器共享 `/tmp` 的 Attach socket 注入）、`defense-detection-shell-analyzer-agent-attach-java-memshell-locate-remove`（依赖 attach 的检查工具）。
- **边界**：sa-jdi/HSDB、heap dump、core dump 仍可检测；Windows 命名管道不适用；`-XX:+DisableAttachMechanism` 下 Attach 本身不可用（既是防御，也意味着攻击者无法用此方式注入）；JVM 重启后失效。

## 检测与防御

- **检测**：在宿主机侧（不依赖 Attach）检查 `/proc/<pid>/task/*/comm` 是否存在 `Attach Listener` 线程，同时 `/tmp/.java_pid<pid>` 不存在——这是「注入后被删 socket」的典型组合；用 auditd/eBPF/fanotify 监控对 `/tmp/.java_pid*` 的 `unlink`；关注 `/tmp` 下 `.attach_pid*` 残留与应用进程写 `/tmp` 的行为。
- **取证替代**：socket 被删后改用 sa-jdi/HSDB dump 真实字节码、堆 dump 或 core dump 分析；也可从宿主机读取 `/proc/<pid>/maps` 与内存镜像。
- **防御**：启动参数加 `-XX:+DisableAttachMechanism` 关闭 Attach；容器内使用私有 `/tmp`（tmpfs）并限制应用用户写权限；应用与运维使用不同 UID；RASP 监控 `addTransformer`/`retransformClasses`；监控「Attach Listener 线程存在但 socket 缺失」这一异常组合。
