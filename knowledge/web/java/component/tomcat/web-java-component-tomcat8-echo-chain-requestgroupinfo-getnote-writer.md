---
id: web-java-component-tomcat8-echo-chain-requestgroupinfo-getnote-writer
title: Tomcat 8 回显链：从 Acceptor 线程反射到 RequestGroupInfo.processors 的活跃 Request，getNote(1) 取 catalina Request 后 getResponse().getWriter() 输出
type: scenario
domain: web
path: web/java/component/tomcat
technique: tomcat8-request-group-info-echo-chain-getnote-writer
aliases:
- Tomcat 回显链
- TomcatEcho
- RequestGroupInfo 回显
- processors RequestInfo
- getNote(1) 转换 Request
- java-object-searcher 挖回显
- Acceptor this$0
- 反序列化回显
tags:
- java
- tomcat
- echo
- request
- response
- reflection
- deserialization
- memshell
- java-object-searcher
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V715
  verified_at: '2026-11-14T01:34:08+08:00'
  notes: 已对照原文与 8 张截图核对：ThreadGroup.threads→Acceptor→target→this/usr/bin/bash→NioEndpoint→AbstractEndpoint.handler→ConnectionHandler.global(RequestGroupInfo)→processors→RequestInfo.req→getNote(1)→catalina Request→getResponse().getWriter() 链与 img03/img04/img06/img07 一致；img04 证实 processors 两项且首项 req 为 null，img05 证实 coyote Response 无 getWriter，img08 证实页面回显 YYDS。未验证点：未在本机 Tomcat8 复跑；原文未标注受影响版本，未设 affected_versions。
---

## 一句话结论

在 Tomcat 8 中已能执行任意 Java 代码但上下文没有 request/response 变量时，可从 `Thread.currentThread().getThreadGroup()` 遍历到名字含 `Acceptor` 的线程，反射 `target` → `this$0` 得到 `NioEndpoint`，再沿 `AbstractEndpoint.handler` → `AbstractProtocol$ConnectionHandler.global`（`RequestGroupInfo`）→ `processors` 列表 → 每个 `RequestInfo.req`（`org.apache.coyote.Request`）→ `getNote(1)` 换成 `org.apache.catalina.connector.Request`，即可拿到绑定响应流的请求，用 `getResponse().getWriter().write()` 把结果写回当前 HTTP 响应，完成反序列化/内存马场景的回显。

## 原理

- **全局请求登记表**：Tomcat 的 `AbstractProtocol$ConnectionHandler` 持有 `global`（`RequestGroupInfo`），其中 `processors` 列表登记每个活跃连接的 `RequestInfo`，`RequestInfo.req` 指向 coyote 层 `org.apache.coyote.Request`。请求处理期间这些对象一直存活，因此从任意线程反射可达。
- **两级 Request**：`org.apache.coyote.Request` 是协议层对象，没有 `getWriter()`；带 `getResponse()` 的是 catalina 层 `org.apache.catalina.connector.Request`。`CoyoteAdapter` 把 catalina Request 放进 coyote Request 的 note 1，所以 `coyoteRequest.getNote(1)` 能完成转换——原文正是卡在「coyote Response 没有 getWriter()」这一点上才发现需要转换。
- **为什么从 Acceptor 线程出发**：Acceptor 线程的 `target` 是 `NioEndpoint$Acceptor`，`this$0` 是 `NioEndpoint`（`AbstractEndpoint` 子类），其 `handler` 字段指向 `ConnectionHandler`，`global` 即 `RequestGroupInfo`。相比「ClassLoader→StandardRoot→StandardContext→ApplicationContext→StandardService→Connector→protocolHandler」的长链，这条链更短、不依赖部署结构，只要 NIO 连接器在工作即可。
- **为什么 processors 里会有 null**：列表包含尚未初始化/历史条目，`req` 可能为 null；遍历时必须先判空再 `getNote(1)`，否则 NPE。
- **java-object-searcher 的定位作用**：在 IDEA 调试断点处用 `SearchRequstByBFS(Thread.currentThread(), keys)`（字段名关键字 `Request`、黑名单 `java.io.File`、`max_search_depth=20`、报告保存到本地）生成对象图报告，可直接看到 `ThreadGroup → threads → Acceptor → target → this$0 → handler → global → processors → RequestInfo → req` 的完整字段路径，再按报告写死反射代码，避免盲猜字段名。
- **回显成立的条件**：代码需在请求处理窗口内执行（或存在任意活跃 `RequestInfo`），`getWriter()` 写入的正是该请求对应的 Response，客户端立即看到输出；若 `processors` 为空，需要先触发一次请求或改在 Filter/Valve 等有请求上下文的点执行。

## 触发条件

- 已能在 Tomcat 8 JVM 内执行 Java 代码（反序列化、表达式注入、内存马加载等），但无法直接拿到当前请求对象；
- 使用 NIO 连接器（`NioEndpoint`）且存在活跃请求（`processors` 非空），执行时机落在请求处理期间；
- 应用 classloader 能反射访问 Tomcat 内部类（通常 catalina/coyote/tomcat-util JAR 对应用可见）；
- 攻击者需要即时回显（而非盲打/外带），且响应通道可达。

## 利用步骤

1. **定位字段路径**：在可执行点用 java-object-searcher 以 `Thread.currentThread()` 为根、字段名含 `Request` 做 BFS（深度 20），生成报告；或在调试器中手工展开线程对象图。
2. **取线程组与 Acceptor**：反射 `ThreadGroup.threads`，遍历线程，筛选 `getName().contains("Acceptor")`。
3. **取 NioEndpoint**：反射线程 `target` 字段得 `NioEndpoint$Acceptor`，再取 `this$0` 得 `NioEndpoint`。
4. **取 ConnectionHandler 与 RequestGroupInfo**：按 `AbstractEndpoint.handler` 取 handler，再取 handler 的 `global`（`RequestGroupInfo`）。
5. **遍历活跃请求**：取 `RequestGroupInfo.processors` 列表，逐项取 `RequestInfo.req`；判空后 `getNote(1)` 转成 `org.apache.catalina.connector.Request`。
6. **写回显**：`request.getResponse().getWriter().write("YYDS")`；访问业务页面即可看到输出（原文访问 `select_shell` 页面回显 YYDS）。

## PoC

```java
ThreadGroup tg = Thread.currentThread().getThreadGroup();
Field ths = ThreadGroup.class.getDeclaredField("threads");
ths.setAccessible(true);
Thread[] threads = (Thread[]) ths.get(tg);
for (Thread t : threads) {
    if (t == null || !t.getName().contains("Acceptor")) continue;
    Field target = t.getClass().getDeclaredField("target"); target.setAccessible(true);
    Object acceptor = target.get(t);
    Field this0 = acceptor.getClass().getDeclaredField("this$0"); this0.setAccessible(true);
    Object endpoint = this0.get(acceptor);
    Field handlerF = Class.forName("org.apache.tomcat.util.net.AbstractEndpoint")
            .getDeclaredField("handler");
    handlerF.setAccessible(true);
    Object handler = handlerF.get(endpoint);
    Field globalF = handler.getClass().getDeclaredField("global"); globalF.setAccessible(true);
    Object group = globalF.get(handler);
    Field procF = group.getClass().getDeclaredField("processors"); procF.setAccessible(true);
    List<?> infos = (List<?>) procF.get(group);
    Field reqF = Class.forName("org.apache.coyote.RequestInfo").getDeclaredField("req");
    reqF.setAccessible(true);
    for (Object info : infos) {
        org.apache.coyote.Request cr = (org.apache.coyote.Request) reqF.get(info);
        if (cr == null) continue;
        org.apache.catalina.connector.Request req =
                (org.apache.catalina.connector.Request) cr.getNote(1);
        req.getResponse().getWriter().write("YYDS");
    }
}
```

说明：字段名（`threads`、`target`、`this$0`、`handler`、`global`、`processors`、`req`）随 Tomcat 版本/连接器实现可能变化（NIO2/APR 需调整），上线前需按目标版本用 java-object-searcher 或调试器确认。

## 变体与关联

- **变体（ClassLoader 入口）**：不遍历线程组，改从 `Thread.currentThread().getContextClassLoader() → StandardRoot → StandardContext → ApplicationContext → StandardService → connectors[0] → protocolHandler → handler → global → processors → req → getNote(1)`，同样能到回显点。
- **变体（无活跃请求）**：先触发一次正常请求再执行；或把代码放进 Filter/Valve/Listener 等有请求上下文的组件中。
- **变体（仅需要请求参数）**：拿到 catalina Request 后还可 `getParameter`/`getHeader` 读取攻击者参数，配合回显形成内存 webshell 的请求入口。
- **关联**：[[java-memshell-thread-object-graph-field-search]]（java-object-searcher 的 BFS 字段搜索方法论）、[[web-java-component-tomcat-handler-memshell]]（同样用 Acceptor→target→this$0 定位 NioEndpoint，但目标是替换 handler 做内存马）、[[web-java-framework-shiro-rememberme-two-stage-memshell-loader]]（ClassLoader 版 TomcatEcho 链与两段式内存马加载）、[[web-java-component-tomcat-nooutbound-echo-jsp-webshell-memshell-fallback-suo5]]（无出网/无回显场景的补充手法）。

## 检测与防御

- **入口防御**：本链是「已能执行代码」后的回显增强，核心仍是阻断代码执行入口（反序列化类白名单、表达式沙箱、及时修补组件漏洞）。
- **RASP/Agent 检测**：监控对 `ThreadGroup.threads`、`Thread.target`、`this$0`、`AbstractEndpoint.handler`、`RequestGroupInfo.processors`、`coyoteRequest.getNote(1)` 的连续反射调用；从非请求线程获取 `Response.getWriter()` 也是强特征。
- **响应侧检测**：静态内容页面出现异常标记串（如固定测试串）；同一请求出现多次 `getWriter().write` 或响应内容与业务不符。
- **加固**：限制应用对 Tomcat 内部类的反射可见性（模块化/JDK 强封装仅提高成本）；对中间件启用 RASP 与类加载监控；及时升级 Tomcat 并减少可执行任意 Java 代码的入口。
