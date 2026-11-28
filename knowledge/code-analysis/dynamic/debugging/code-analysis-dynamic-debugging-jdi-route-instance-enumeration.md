---
id: code-analysis-dynamic-debugging-jdi-route-instance-enumeration
title: JDI 附加 JDWP 后按框架路由类取存活实例枚举 API 入口：classesByName + instances 给半自动代码审计收敛可达面
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: jdi-attach-route-instance-enumeration
aliases:
- JDI 路由枚举
- JDWP 提取路由
- classesByName instances
- 动态路由分析
- router-router
- 运行时 API 入口清单
tags:
- java
- jdi
- jdwp
- dynamic-analysis
- code-audit
- route-enumeration
- spring
- tomcat
- jersey
- struts
- jetty
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V706
  verified_at: '2026-11-13T22:22:02+08:00'
  notes: 已对照原文与2张架构图核对：SocketAttachingConnector(hashmap hostname/port/timeout)、classesByName("org.apache.catalina.mapper.Mapper")+refs.get(0).instances(0) 与原文代码一致；Spring/Jetty/Jersey/Struts/Tomcat 路由类清单及 Tomcat6/7/8/9 包名对照与原文一致；断点方案缺陷(需触发请求/父类断点收不到子类/并发卡死)与无断点无法调方法的边界均出自原文；PoC 为结构遍历演示并注明字段名随版本变化；dedup 仅 related 于 JDWP 攻击侧/断点调试卡，非同链；未连接 JDWP/未执行代码
---

## 一句话结论

目标 JVM 开启 JDWP 后，用 JDI 的 `SocketAttachingConnector` 附加得到 `VirtualMachine`，再按框架固定的路由注册类名执行 `classesByName(...)` + `ReferenceType.instances(0)` 取出运行中的路由注册对象，递归读取其内部字段即可枚举产品真正注册的 URL/Controller 清单——这份「运行时 API 入口表」再与 CodeQL 等静态分析结果求交，可以过滤掉大量不可达告警，比静态读配置、Java Agent 插桩和断点调试都更省事。

## 原理

- **JDWP 是调试通道，JDI 是它的 Java 客户端 API**：目标以 `-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005` 启动后，本机可通过 `SocketAttachingConnector` 的 `attach()` 拿到目标 JVM 的 `VirtualMachine` 引用，后续所有类/实例查询都走调试协议，与目标应用零依赖、零字节码改动。
- **路由注册表就是普通 Java 对象**：Tomcat 的 `org.apache.catalina.mapper.Mapper`、Spring MVC 的 `RequestMappingHandlerMapping`/`SimpleUrlHandlerMapping`、Jetty 的 `ServletContextHandler`、Jersey 的 `ServletContainer`、Struts 的 `ModuleConfigImpl`/`DefaultConfiguration` 都在运行时持有 URL→handler 的映射结构。`vm.classesByName("org.apache.catalina.mapper.Mapper")` 返回已加载的 `ReferenceType`，`refs.get(0).instances(0)` 返回该类的全部存活 `ObjectReference`（含尚未 GC 的旧对象，可能有重复实例）。
- **只读对象结构就能拿到路由**：拿到注册对象后通过 `ObjectReference.getValues(...)` 逐字段读取（如 Spring 的 `mappingRegistry`、Tomcat Mapper 的内部 map），即可还原 URL pattern 与对应 Controller 类。这一步不需要触发任何请求，也不依赖应用是否把路由写在配置文件里。
- **为什么不用断点**：断点（`createBreakpointRequest`）是事件驱动的，必须等到目标代码执行到断点才有线程上下文。要等 Spring/Jersey 的路由查找执行，就得构造能通过鉴权 Filter（如 token 校验）的真实请求；高并发下大量请求会堆积在断点上，把目标拖死。且断点只对具体方法实现生效，父类上的断点收不到子类重写方法的执行。
- **为什么不用 Java Agent**：Agent 要增强字节码，存在与产品依赖/JVM 版本的兼容问题，路由注册与类加载时序也不一致；JDI 独立进程运行，只消费调试事件或查询，不存在依赖冲突。
- **边界**：在「内存搜索实例」模式下没有断点事件，也就没有可用的线程环境，只能读对象字段、不能调用对象方法；但路由枚举只需要字段读取，因此足够。该模式可能拿到同类的多个实例，需要按对象 ID 去重。

## 触发条件

- 目标 JVM 以 JDWP 启动（`-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=<port>`），且本机到该端口网络可达（常见为仅绑定 127.0.0.1 的本地调试场景）。
- 审计方有 JDK（含 JDI）与目标产品对应的框架版本知识，能确认路由注册类的实际包名/字段名。
- 仅在自己的靶场、授权测试环境或本地复现环境中使用；生产环境不应暴露 JDWP。

## 利用步骤

1. 在目标启动参数中加入 JDWP（靶场/本地环境），确认端口监听。
2. 用 `SocketAttachingConnector` 附加，设置 hostname/port/timeout，拿到 `VirtualMachine`。
3. 按框架选择路由注册类名：Tomcat 8/9 用 `org.apache.catalina.mapper.Mapper`（6/7 用 `org.apache.tomcat.util.http.mapper.Mapper`）；Spring 用各 `*HandlerMapping` 实现；Jetty 用 `WebAppContext`/`ServletContextHandler`；Jersey 1.x/2.x 用两个不同包名的 `ServletContainer`；Struts 1.x/2.x 用 `ModuleConfigImpl`/`DefaultConfiguration`。
4. `classesByName` 取 `ReferenceType`，`instances(0)` 取存活实例，递归读取字段还原 URL→handler 映射（可先 `dump` 对象结构再写解析器）。
5. 输出「运行时可达路由 + Controller 类/方法」清单，与静态分析（CodeQL/Semmle 等）的 sink 结果按类与方法求交，优先审计真正可达的入口。
6. 若目标暴露了 Spring Boot Actuator `/actuator/mappings` 或 Tomcat 管理器等路由清单接口，也可作为交叉验证来源（但生产通常关闭）。

## PoC

```java
import com.sun.jdi.*;
import com.sun.jdi.connect.*;
import java.util.*;

public class RoutePeek {
    public static void main(String[] args) throws Exception {
        SocketAttachingConnector conn = new SocketAttachingConnector();
        Map<String, Connector.Argument> a = conn.defaultArguments();
        a.get("hostname").setValue("127.0.0.1");
        a.get("port").setValue("5005");
        a.get("timeout").setValue("3000");
        VirtualMachine vm = conn.attach(a);

        List<ReferenceType> refs = vm.classesByName("org.apache.catalina.mapper.Mapper");
        if (!refs.isEmpty()) {
            List<ObjectReference> instances = refs.get(0).instances(0);
            System.out.println("Mapper instances: " + instances.size());
            for (ObjectReference obj : instances) {
                // 读取 obj 的字段（如内部 map）还原路由；此处仅演示结构遍历
                for (Field f : obj.referenceType().allFields()) {
                    System.out.println(f.name() + " : " + f.typeName());
                }
            }
        }
        vm.dispose();
    }
}
```

说明：字段名随框架版本不同而变化，实际解析需按目标版本读取 `ReferenceType.fields()` 后取 `Value`；同一类存在多个实例时按 `ObjectReference.uniqueID()` 去重。

## 变体与关联

- **字节码侧对照**：sa-jdi `ClassDump` 可从运行中的 JVM dump 已加载类字节码用于内存马检测，见 [[defense-detection-sajdi-classdump-memshell-bytecode]]；本卡关注的是实例字段中的路由表，而非类字节码。
- **断点式动态分析**：需要跟踪具体漏洞链时仍要用断点，参见 [[code-analysis-dynamic-debugging-java-jdwp-vulhub-docker-remote]] 与 [[code-analysis-dynamic-debugging-springboot-fatjar-docker-remote-debug-no-source]]；路由枚举与断点跟踪是互补关系。
- **攻击侧边界**：JDWP 端口暴露本身可被用于方法调用/RCE，见 [[pentest-initial-access-jdwp-exposed-jvm-debug-rce]] 与 [[web-java-rce-jdwp-inject-reverse-java-memory-shell-scriptengine]]；本卡是审计方主动接入的读取式用法，不涉及命令执行。
- **延伸设想**（原文提出、未给出实现）：在 IO/`Runtime.getRuntime()` 等敏感类方法上下断点，做「哪些 API 触发文件读写/命令执行/SQL」的运行时污染点监控；该方向依赖断点事件与请求触发，落地成本高于路由实例枚举。

## 检测与防御

- 生产 JVM 不开启 JDWP；调试参数不得进入生产启动脚本/容器镜像；必须使用时绑定 `127.0.0.1` 并加防火墙与访问控制（JDK 9+ 用 `address=*:5005` 时尤其危险）。
- 监控异常 JDWP 连接：5005 等调试端口的非本地连接、调试握手特征；排查容器 `JAVA_TOOL_OPTIONS`/启动命令中是否被注入 `-agentlib:jdwp`。
- 收敛路由暴露面：关闭 Actuator `mappings` 等路由清单端点，管理端口与业务端口分离。
- 对审计方：仅在授权环境 attach，读取对象字段不会修改目标状态，但 `VirtualMachine` 也具备方法调用能力，工具应显式禁止 invoke，避免误操作影响目标。
