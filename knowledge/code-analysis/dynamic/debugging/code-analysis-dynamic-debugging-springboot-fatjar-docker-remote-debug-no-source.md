---
id: code-analysis-dynamic-debugging-springboot-fatjar-docker-remote-debug-no-source
title: 无源码调试 Docker 中 Spring Boot fat jar：解压 BOOT-INF 依赖 + IDEA Remote JVM Debug
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: springboot-fatjar-docker-remote-debug-no-source
aliases:
- 无源码 Java 远程调试
- Docker jar 断点调试
- BOOT-INF 解压调试
- IDEA 附加 Docker JVM
- backend jar 调试
tags:
- java
- spring-boot
- docker
- jdwp
- remote-debugging
- idea
- fat-jar
- code-audit
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V702
  verified_at: '2026-11-13T20:33:56+08:00'
  notes: 已对照原文与61张图（img/01-08）核对：Docker Desktop View files 取 jar、Inspect 中 JAVA_APP_JAR=/opt/apps/backend-1.18.4.jar、IDEA 解压 BOOT-INF/classes+lib 加依赖、Remote JVM Debug Port 5005/JDK5-8/Use module classpath、docker run 追加 -agentlib:jdwp=...address=5005 与 -p 127.0.0.1:5005:5005、Connected to the target VM 均与截图一致。未验证点：未在本机复跑；卡内 docker cp 为对原文 Docker Desktop View files 的等价替代；原文未标注组件受影响版本（backend-1.18.4.jar 仅为审计目标），affected_versions 未设置；frontmatter 无 sources/source_url。
---

## 一句话结论

只有 Docker 镜像里的 Spring Boot fat jar、拿不到源码时，可把 jar 从容器拷出，解压 `BOOT-INF/classes` 与 `BOOT-INF/lib` 并作为 IDEA 模块依赖（反编译视图），再在容器启动命令追加 `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005` 并映射 5005 端口，用 IDEA Remote JVM Debug 附加后即可对反编译类下断点、单步跟踪审计目标代码。

## 原理

- Spring Boot fat jar 的布局是 `BOOT-INF/classes/`（应用自身 class）与 `BOOT-INF/lib/`（依赖 jar），启动类在 `org.springframework.boot.loader`。JDWP 断点按“类名 + 行号”映射，只要 IDEA 的模块 classpath 能解析出与运行中 jar 完全一致的 class 文件，就能命中；IDEA 会以反编译视图显示 .class，无需源码。
- jar 从容器内取出后，项目里同时加入：原始 jar（或 `BOOT-INF/classes` 目录）作为模块依赖，以及解压后的 `BOOT-INF/lib/*.jar` 作为库依赖。这样类型解析、行号表和调用栈都能对上。
- 调试参数必须加在 `-jar` 之前（JVM 参数位置）：`java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005 -jar /opt/apps/backend-1.18.4.jar`。`server=y` 让目标 JVM 监听，`suspend=n` 表示启动不等待调试器。
- Docker 还需把调试端口映射到宿主机：原启动命令的 `-p 8091:8081` 后追加 `-p 127.0.0.1:5005:5005`；IDEA 配置 Attach to remote JVM、Transport Socket、Host localhost、Port 5005、JDK 5-8，选择解析 jar 的模块作为 classpath。
- 断点命中后即可查看调用栈、参数、局部变量，配合 Controller/Service 的反编译代码完成代码审计。

## 触发条件

- 目标以 Spring Boot fat jar 形式运行在 Docker 中，能拿到镜像/容器文件（docker cp 或 Docker Desktop 的 Files/View files）并修改启动参数。
- 本地有 JDK 与 IDEA，且能访问目标 5005 端口（本地映射或网络可达）。
- jar 与运行中版本一致（同一文件），否则行号/类版本不匹配断点可能错位。
- 仅用于授权审计/本地实验环境。

## 利用步骤

1. 在 Docker Desktop 容器详情或 `docker inspect` 中找到 jar 路径（如 `/opt/apps/backend-1.18.4.jar`），用 `docker cp` 拷到本地。
2. IDEA 新建 Java 项目，把 jar 添加为依赖（右键 Add as Library）；再解压 jar，将 `BOOT-INF/lib` 下所有 jar 添加为库依赖，把 `BOOT-INF/classes`（或解压出的 class 目录）加入模块依赖/源路径。
3. 复制容器原启动命令（Copy docker run），在 `java` 后插入 `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005`，在端口映射后追加 `-p 127.0.0.1:5005:5005`，用该命令启动容器。
4. IDEA `Run > Edit Configurations > Remote JVM Debug`：Debugger mode = Attach to remote JVM，Transport = Socket，Host = localhost，Port = 5005，JDK 选 5-8，Use module classpath 选第 2 步的模块。
5. 点击 Debug，看到 `Connected to the target VM, address: 'localhost:5005'` 后，在反编译的 Controller/Service 方法上下断点，发送请求触发并审计。

## PoC

```bash
# 1) 从容器拷出 jar（容器名/路径按实际）
docker cp <container>:/opt/apps/backend-1.18.4.jar ./backend-1.18.4.jar
mkdir backend && cd backend && jar xf ../backend-1.18.4.jar

# 2) 原启动命令追加 JDWP 与端口映射（示例）
docker run ... \
  -p 8091:8081 \
  -p 127.0.0.1:5005:5005 \
  <image> \
  java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005 \
       -jar /opt/apps/backend-1.18.4.jar
```

```text
# IDEA Remote JVM Debug：
# Debugger mode: Attach to remote JVM
# Transport: Socket   Host: localhost   Port: 5005   JDK: 5-8
# Use module classpath: 含 backend-1.18.4.jar 与 BOOT-INF/lib 的模块
# 连接成功：Connected to the target VM, address: 'localhost:5005'
```

## 变体与关联

- 变体：有源码时直接以源码模块作为 classpath，无需解压 jar；有条件可 `mvn` 构建同版本源码。
- 变体：JDK 9+ 需 `address=*:5005`；不改启动命令时可用 `JAVA_TOOL_OPTIONS=-agentlib:jdwp=...` 注入；K8s 用 `kubectl port-forward` 转发 5005。
- 关联：[[code-analysis-dynamic-debugging-java-jdwp-vulhub-docker-remote]]（有源码的 Vulhub JDWP 远程调试基线）、[[pentest-initial-access-jdwp-exposed-jvm-debug-rce]]（JDWP 暴露在不可信网络时的未授权 RCE 风险）、[[pentest-recon-arbitrary-file-read-jar-download-decompile-audit]]（先取 jar 再反编译审计）。
- 边界：断点不命中通常是 jar 版本/类加载器不一致（Spring Boot loader 与模块 classpath 不同）、行号表被优化或 IDEA 未把 BOOT-INF/classes 加入依赖；生产环境开启 JDWP 且对外暴露等同于 RCE。

## 检测与防御

- 检测：JVM 启动参数中出现 `-agentlib:jdwp`/`jdwp:transport`；容器发布 5005 等调试端口；外部连接调试端口的流量。
- 防御：生产镜像严禁携带 JDWP 参数；禁止对外发布调试端口；本地调试结束关闭容器；按最小权限限制容器文件与启动参数修改。
