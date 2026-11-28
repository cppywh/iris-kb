---
id: web-java-classloader-agent-memshell-shutdownhook-revive
title: Agent 内存马复活——ShutdownHook 在 JVM 关闭时从内存还原 agent/inject jar 并重新 Attach 注入
type: scenario
domain: web
path: web/java/classloader
technique: java-agent-memshell-shutdownhook-revive
aliases:
- 内存马复活
- 内存马持久化
- ShutdownHook 内存马
- 关闭钩子复活
- rebeyond memshell persist
- agent 内存马重启恢复
tags:
- java
- memshell
- agent
- persistence
- shutdown-hook
- attach
- tomcat
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V839
  verified_at: '2026-11-16T01:48:01+08:00'
  notes: 已对照原文与补读的3张外部图（xzfile.aliyuncs.com）核对：Agent.java agentmain 末尾在 initLoad/readInjectFile/readAgentFile/clear 后调用 Agent.persist()；persist 注册名为 shutdown Thread 的钩子，writeFiles 把 injectFileBytes/agentFileBytes 还原为 inject.jar/agent.jar 到 java.io.tmpdir，再 startInject；startInject 为 Thread.sleep(2000) 后 Runtime.exec("java -jar <tmp>/inject.jar <password>")，与卡一致。已按原图把 PoC 中 /tmp 改为 java.io.tmpdir 并注明 sleep(2000)。修正原文『kill pid 触发钩子』为仅 SIGTERM 等可捕获信号，卡的表述正确。原文未给完整工程与版本，PoC 未复跑
---

## 一句话结论

Java Agent 型内存马在 `agentmain` 中注册 JVM ShutdownHook：注入后把 agent.jar 与 inject.jar 的字节保存在内存中并删除磁盘文件，待 Tomcat/JVM 关闭时由钩子线程把两个 jar 还原到磁盘、执行重新 attach 注入，使内存马在容器重启后自动复活，弥补「内存马重启即消失」的弱点。

## 原理

- **内存马的弱点**：无文件内存马只存在于 JVM 内存，进程重启即消失；而 ShutdownHook 是 JVM 在正常关闭流程中一定会执行的机制（正常退出、`System.exit()`、Ctrl+C/SIGTERM、注销/关机等），攻击者可以把「重新注入」挂在这个时机。
- **保留内存字节是前提**：为减少磁盘痕迹，冰蝎/rebeyond memshell 在 agent 注入后会删除 agent.jar、inject.jar；若要在重启时恢复，必须在删除前把两个 jar 的字节读入内存（如静态 byte[] 或资源），否则关闭时无物可还原。
- **persist + startInject**：agent 类在注入完成后调用 `persist()`，用 `Runtime.getRuntime().addShutdownHook(new Thread(...))` 注册钩子；钩子线程把内存中的 agent.jar、inject.jar 写回文件，`startInject()` 再调用 `Runtime.getRuntime().exec` 启动注入程序，重新 `VirtualMachine.attach` 到重启后的 JVM 并 `loadAgent`，恢复内存马。
- **时序问题**：ShutdownHook 在旧 JVM 退出阶段运行，而真正可 attach 的是重启后的新 JVM；注入程序需要等待/轮询新进程（如按 `jps` 的 `Bootstrap` 进程名或端口出现），否则 attach 会失败。原文引用 rebeyond memshell 的 persist/startInject 实现截图，未给出完整可复现代码，时序处理是该技术的主要不确定性。
- **触发边界**：SIGTERM/正常停机/`System.exit` 会执行钩子；`SIGKILL`（`kill -9`）、JVM 崩溃、`Runtime.halt()` 不执行 ShutdownHook，因此强杀或整容器销毁时不会复活。原文把「Kill pid 命令导致的退出」列为钩子触发场景，实际仅对可捕获的终止信号（如 SIGTERM）成立。

## 触发条件

- 已通过 Agent 方式植入内存马，且攻击者控制 agent 代码；
- agent 在注入后保留了 agent.jar/inject.jar 的字节并可注册 ShutdownHook；
- 目标 Tomcat/JVM 由服务脚本、systemd、容器编排等自动拉起，关闭后会有新 JVM 出现；
- 攻击者进程对目标主机有写文件、执行 java、attach 新 JVM 的权限（同 UID 或 root）。

## 利用步骤

1. 准备两个 jar：agent.jar（`agentmain` 内完成内存马注入）与 inject.jar（执行 `VirtualMachine.attach(pid)` + `loadAgent(agent.jar)` 的注入器）。
2. 首次注入时，把两个 jar 的字节读入内存（静态字段/类资源），删除磁盘上的 jar 文件以减少落地痕迹。
3. 在 agent 类中调用 `persist()`：注册 ShutdownHook，钩子线程负责还原 jar 文件并调用 `startInject()`。
4. `startInject()` 启动注入进程；注入进程等待/定位重启后的目标 JVM（按 `Bootstrap`、端口或进程名），attach 后 loadAgent。
5. 重启 Tomcat，验证钩子执行后新 JVM 被重新注入，原内存马 URL 仍可执行命令。
6. 若服务被 `kill -9` 或整容器销毁，钩子不执行，需重新人工注入。

## PoC

无完整 PoC（原文引用 rebeyond memshell 项目的 persist/startInject 源码截图，未给出可直接运行的工程）。按原文截图示意：

```java
// agentmain 末尾：initLoad → readInjectFile/readAgentFile 把 jar 字节读入内存 → clear 删除磁盘 jar → persist()
static byte[] agentBytes, injectBytes;

public static void persist() {
    Thread t = new Thread(() -> {
        try {
            String tmp = System.getProperty("java.io.tmpdir");
            Files.write(Paths.get(tmp, "inject.jar"), injectBytes);  // 从内存还原
            Files.write(Paths.get(tmp, "agent.jar"), agentBytes);
            startInject();  // 原文：Thread.sleep(2000) 后 exec "java -jar <tmp>/inject.jar <password>"
        } catch (Exception ignored) {
        }
    });
    t.setName("shutdown Thread");
    Runtime.getRuntime().addShutdownHook(t);
}
```

注入器侧仍是标准的 `VirtualMachine.attach(pid)` + `loadAgent(path)`；pid 需在重启后重新获取，原文以固定 `Thread.sleep(2000)` 等待新 JVM。

## 变体与关联

- **变体**：不删除磁盘 jar 时无需还原步骤，直接在钩子里启动注入器；也可把 jar 字节藏在内存马 ClassLoader 的资源或注册表/临时文件中；用 systemd/计划任务守护进程替代 ShutdownHook。
- **关联卡片**：`web-java-classloader-attach-api-jvmti-agent-memory-shell`（Attach + retransform 注入基础）、`web-java-classloader-agent-memshell-antidetect-java-pid-delete`（同一 agent 内的反查杀选项）、`web-java-classloader-agentnofile-jni-getcreatedjavavms-jvmtienv`（无文件 Agent 注入）、`defense-detection-shell-analyzer-agent-attach-java-memshell-locate-remove`（attach 型查杀）、`defense-detection-sajdi-classdump-memshell-bytecode`（重启前后 dump 字节码取证）。
- **边界**：`SIGKILL`/崩溃/`Runtime.halt()` 不触发钩子；等待新 JVM 的时序实现不当会复活失败；容器被整体重建时磁盘还原的文件也可能丢失；攻击者需要保留内存字节，增大堆内存痕迹，易被 heap dump 发现。

## 检测与防御

- **检测**：线程 dump/进程侧检查是否存在自定义 ShutdownHook 线程；堆 dump 中检索完整 jar/zip 字节（`PK\x03\x04`）与 agent/inject 类；监控 JVM 关闭阶段出现 `java -jar` 子进程或新的 attach 行为；Tomcat 重启后短时间内出现 `.attach_pid`/`.java_pid` 与 `loadAgent` 痕迹。
- **防御**：`-XX:+DisableAttachMechanism` 关闭 Attach；限制应用用户对磁盘/tmp 的写权限与执行 java 的能力；服务停机使用 `kill -9` 或整容器销毁以跳过 ShutdownHook（应急时）；RASP/Agent 监控 `addShutdownHook` 与 `VirtualMachine.attach`；对重启后的 JVM 做基线字节码校验。
