---
id: web-java-component-tomcat-poller-memshell-traffic-monitor
title: Tomcat Poller 内存马：重写 processKey 在业务前后读取原始 buffer 流量，经 WebSocket 实时外送实现全流量监控
type: scenario
domain: web
path: web/java/component/tomcat
technique: tomcat-poller-memshell-traffic-monitor
aliases:
- Poller 内存马
- processKey 内存马
- trojan-eye
- 全流量监控内存马
- Tomcat 流量嗅探内存马
- unRead 流量监控
tags:
- java
- tomcat
- memshell
- poller
- nio
- endpoint
- websocket
- traffic-monitor
- raw-socket
- persistence
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V808
  verified_at: '2026-11-15T09:43:34+08:00'
  notes: 已对照原文与3张图片核对：Poller 位置/全局单线程/crash 风险、继承 Poller 重写 processKey、KeyAttachment bufHandler 的 readbuf/writebuf、attachment.read+unRead 代码、NGINX WebSocket 配置均与原文一致；已注明 PoC 为文章片段整理且 read/unRead 取自原文。原文未展示端到端流量抓取（完整实现仅在 GitHub 项目），confidence medium 合理。dedup 仅 related（handler/executor/adapter/upgrade 不同注入点）；dup-scan 无涉及 pair；无版本信息。
---

## 一句话结论

Tomcat NIO 的 Poller 是连接器里最前置的全局线程，负责处理每个已就绪 socket 的 `processKey`；把 Poller 替换为自定义子类并在 `super.processKey(...)` 前后插入逻辑，就能在 Web 业务处理前后读取连接 buffer 中的原始请求/响应字节，再通过一条常驻的 WebSocket 连接把这些流量实时外送给攻击者，形成“给木马带眼睛”的全流量监控内存马。

## 原理

- **Poller 的位置**：连接器内 `Acceptor` 只负责监听端口并把新连接交给 `Poller`；Poller（Tomcat 8/9、Spring Boot 内置 Tomcat 中为全局唯一线程）对就绪的 `SelectionKey` 调用 `processKey`，后者创建 `SocketProcessor` 提交给 `Executor` 线程池，之后才进入 `Processor`/`Adapter` 与业务容器。因此在 Poller 层能拿到尚未被业务解析的 socket 原始数据。
- **注入方式**：继承 Poller、重写 `processKey(SelectionKey, NioEndpoint.NioSocketWrapper)`：
  - 在 `super.processKey(sk, attachment)` 之前写自定义逻辑（Web 业务处理前）；
  - 在 `super.processKey(sk, attachment)` 之后写逻辑（业务处理后）；
  - 直接 `return` 即可跳过 Web 业务。
  该替换依赖已有一次 Java 代码执行能力，文章给出的是核心类设计（`trojan-eye` 项目），注入/加载细节未在正文完整展开。
- **为什么不用 Acceptor/Executor**：Acceptor 只做监听与转发，不处理具体连接数据；Executor 的任务类一请求一线程、没有全局视角，且流程本来就经过 Poller，性能和灵活性都不如 Poller。Poller 的代价是它是全局唯一线程，自定义逻辑一旦抛未捕获异常，Poller 线程终止会导致整个 Tomcat 失去连接处理能力而崩溃——这是该内存马最大的风险点，必须保证代码不出错。
- **请求/响应数据的获取**：每个连接在 `NioEndpoint$KeyAttachment` 中持有 `NioBufferHandler`（`readbuf`/`writebuf`），其中保存的是上一个请求和响应；高版本 Tomcat 的 request buffer 默认不保留请求数据。文章的做法是在每次请求时用：
  ```java
  ByteBuffer allocate = ByteBuffer.allocate(8192);
  int read = attachment.read(false, allocate);
  ByteBuffer allocate1 = ByteBuffer.allocate(read);
  allocate1.put(allocate.array(), 0, read);
  allocate1.position(0);
  attachment.unRead(allocate1);
  ```
  先把本次请求字节读出来再 `unRead` 放回，保证正常业务不受影响；这样每次都能拿到“上一次请求”的完整请求/响应记录（延迟一拍）。
- **为什么“处理之后”拿不到本次响应**：`super.processKey` 只是把任务提交给线程池后立刻返回，不等待业务完成；Poller 线程与业务线程之间没有同步机制，所以无法在 `processKey` 返回前拿到本次响应。作者利用 buffer 缓存的“上一请求”特性绕过了这个限制，代价是数据延迟一次请求。
- **外送通道**：需要一个常驻连接把抓到的数据带出。短连接会产生大量 HTTP 请求、流量异常且拿到的是自己的请求；Keep-Alive 毒化 socket 又会遇到 NGINX 默认不支持 upstream 长连接（需 `keepalive 3000` 等配置）。文章的方案是 WebSocket：服务端维护一个 WebSocket 通信列表，Poller 每次把缓存的请求/响应数据推给列表中的每个监听器。WebSocket 在完成一次协议升级后不再走 HTTP，代理日志通常只留一条升级记录，隐蔽性较好；NGINX 只需标准 `proxy_set_header Upgrade/Connection` 与足够的 `proxy_read_timeout` 即可转发。
- **数据模型**：客户端预先建立 WebSocket 监听连接，之后发往业务的每个请求都会被 Poller 记录并推送（包括上一次的请求与响应），攻击者据此实时查看 URL、参数、Cookie、响应正文、后台接口等，用于凭据收集与横向。

## 触发条件

- 目标为 NIO 的 Tomcat 8/9 或 Spring Boot 内置 Tomcat（存在 `NioEndpoint.Poller`、`SocketWrapperBase.read/unRead`）。
- 攻击者已有一次 Java 代码执行/类加载能力（JSP、反序列化、表达式注入等），能把自定义 Poller 类加载进 Tomcat 并替换/接管 Poller 实例。
- 自定义 Poller 代码在所有路径上无未捕获异常（否则整站不可用）。
- 存在可维持的 WebSocket 连接（直连或 NGINX 正确配置 Upgrade/长连接）；攻击者能读取该 WS 数据。
- 目标业务流量经过该 Tomcat 实例，且攻击者能持续在线接收。

## 利用步骤

1. 通过任意代码执行入口加载自定义 Poller 子类，反射取得当前 `NioEndpoint` 的 Poller 实例并替换为恶意实例（或通过字节码增强让原 Poller 执行自定义 `processKey`）。
2. 在 `processKey` 开头按文章方式 `attachment.read(false, buf)` + `unRead` 读取本次请求原始字节，与 `attachment` 的 `NioBufferHandler` 中上一请求/响应缓存一起暂存。
3. 调用 `super.processKey(sk, attachment)` 让业务继续；或按需直接返回跳过业务。
4. 把暂存的请求/响应记录推送给已注册的 WebSocket 监听器（遍历通信列表逐个 send）。
5. 攻击者客户端建立 WebSocket 监听连接并持续接收；在后台实时查看业务流量，提取凭据、接口和敏感数据。
6. 为避免整站崩溃，所有异常必须内部捕获；上线前在测试环境压测 Poller 逻辑。

## PoC

根据文章片段整理的核心结构（非完整可运行代码；read/unRead 取自原文代码块）：

```java
@Override
protected void processKey(SelectionKey sk, NioEndpoint.NioSocketWrapper attachment) {
    // 业务处理前：读取并回收本次请求
    ByteBuffer allocate = ByteBuffer.allocate(8192);
    int read = -1;
    try {
        read = attachment.read(false, allocate);
    } catch (IOException e) {}
    if (read > 0) {
        ByteBuffer allocate1 = ByteBuffer.allocate(read);
        allocate1.put(allocate.array(), 0, read);
        allocate1.position(0);
        attachment.unRead(allocate1);      // 放回输入流，业务正常解析
        capture(allocate.array(), read);   // 交给 WebSocket 外送逻辑
    }

    super.processKey(sk, attachment);      // 继续 Tomcat 正常流程

    // 业务处理后（注意：此时业务可能尚未执行完）
}
```

```nginx
# 让 NGINX 正确转发 WebSocket 监听连接
location /sell {
    proxy_pass http://127.0.0.1:8080/;
    proxy_http_version 1.1;
    proxy_read_timeout 3600s;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```

文章仅展示核心类结构与 NGINX 配置，完整实现（Poller 替换、WebSocket 通信列表、数据封装）见作者项目 `Kyo-w/trojan-eye`；本库未复跑。

## 变体与关联

- **连接器层其他注入点**：Handler（`AbstractEndpoint.Handler`，最靠前）> Poller（本卡，Endpoint 的 selector 线程）> Executor（`NioEndpoint.executor`）> Adapter（`AbstractProcessor.adapter`，进入容器前）。Handler 内存马的 read/unRead 原始请求嗅探见 [[web-java-component-tomcat-handler-memshell]]，Executor/Adapter 见 [[web-java-component-tomcat-executor-memshell]]、[[web-java-component-tomcat-adapter-memshell]]。
- **WebSocket 载体**：Tomcat UpgradeProtocol/WebSocket 端点内存马见 [[web-java-component-tomcat-upgrade-memshell]]；防检测查杀见 [[defense-detection-websocket-memshell-arthas-remove]]。
- **替代外送通道**：Keep-Alive 毒化 socket（需 NGINX `keepalive` 配置）、NGINX stream TCP 代理（1.9.0+）、反连自定义 TCP；短连接因流量异常和自流量污染不推荐。
- **目标扩展**：除监控外，可在 `processKey` 前按 URL/参数拦截并改写请求、在业务前直接返回攻击者响应（钓鱼/挂马），或收集全站 Cookie/Token。
- **版本边界**：Tomcat 8.0 以前无 `SocketWrapperBase`/`unRead` 回收机制，buffer 读取方式需调整；NIO2/APR 的 Endpoint/Poller 结构不同。

## 检测与防御

- **运行时**：检查 `NioEndpoint.poller` 实际类是否为 `org.apache.tomcat.util.net.NioEndpoint$Poller`；出现自定义 Poller 子类/匿名类即高置信告警；用 arthas vmtool/内存 dump 枚举 endpoint、poller 与 KeyAttachment 的 `poller` 字段（文章调试截图即显示 `poller = {Trojango@...}`）。
- **类与字节码**：搜索继承 `Poller` 且重写 `processKey`、调用 `SocketWrapperBase.read/unRead` 的类；JSP 编译类中出现 `NioEndpoint`/`Poller` 反射链；WebSocket 端点列表中出现非业务注册的 Endpoint。
- **行为**：Tomcat 出现无法解释的全站不可用（Poller 线程异常终止）；非业务 WebSocket 长连接持续存在；服务端向外部 WS 推送全站请求数据的异常流量；访问日志与容器内实际请求不一致（Poller 层看到但容器未记录）。
- **防御**：优先修复代码执行入口；RASP/Java Agent 监控 `Poller.processKey` 与 `NioEndpoint.poller` 替换；限制 JNDI/反序列化/表达式注入；对 WebSocket 连接做来源与注册审计；重启可清除内存马但入口需同步修复。
- **排查**：对比 Tomcat 原始类加载情况，检查 `NioEndpoint` 的 poller 字段与线程栈；分析异常 WebSocket 连接的目标与数据。
