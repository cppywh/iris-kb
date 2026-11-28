---
id: tools-burp-auth-analyzer-plus-cross-site-authz
title: Burp Auth Analyzer 魔改支持跨站越权：按修改后的 Host 头 buildHttpService 重建 IHttpService 再 makeHttpRequest
type: scenario
domain: tools
path: tools/burp
technique: burp-auth-analyzer-cross-site-authz
aliases:
- Auth Analyzer Plus
- Auth Analyzer 魔改
- 跨站越权测试
- 同一套系统多站点越权
- buildHttpService 替换目的 Host
- makeHttpRequest 换目标站点
tags:
- burp
- extension
- auth-analyzer
- authz
- idor
- host-replace
- ihttpservice
- java
- pentest
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V744
  verified_at: '2026-11-14T09:22:08+08:00'
  notes: 已对照原文与全部23图核对：RequestController 中 makeHttpRequest(originalRequestResponse.getHttpService(), message) 为改点，最终代码 buildHttpService(newHost, service.getPort(), service.getProtocol()) 重建 IHttpService 后重发，图14/图19-22 印证“仅改 Host 头文本不改变目的地”；跨站越权 A/B/C 方法论与图7-8一致。PoC 中 trim() 为核对时补充的健壮化建议（原文未 trim），其余与原文代码一致；未实际编译运行插件。工具卡无组件版本，未设 affected_versions。dedup 全 new，dup-scan.json 无涉及本卡的 pair。
---

## 一句话结论

魔改 Burp 的 Auth Analyzer 插件（或其 RequestController），在按会话替换 Cookie 等头的同时解析替换后报文中的 Host 头，用 `helpers.buildHttpService(newHost, port, protocol)` 构造新的 `IHttpService` 再 `makeHttpRequest(newService, message)`，即可把 A 站管理员的请求真正发往 B 站并携带 B 站普通用户 Cookie，用于同一套系统多站点部署下的跨站越权测试。

## 原理

- Authz、Auth Analyzer 这类越权测试插件的原理是：把请求中的 Cookie/Session 等认证头按配置替换成另一个账号的凭据，对同一路径重发，再对比原始响应与替换后响应（状态码、长度、DIFFERENT 标记）来判断低权限账号是否访问了高权限资源。
- 原版插件只支持同一域名下的头替换。即使把报文里的 `Host` 头文本改成网站 B，重发时 `makeHttpRequest` 使用的仍是原请求的 `IHttpService`（host/port/protocol 三元组），TCP 连接目标由这个对象决定，报文中的 Host 头只是文本；因此实际访问的还是网站 A。这是理解本条修改的关键：**改报文 ≠ 改目的地**。
- 修改点位于 Auth Analyzer 源码 `RequestController.java` 中执行 `makeHttpRequest(originalRequestResponse.getHttpService(), message)` 的位置。在发请求前遍历已修改的 headers，若存在以 `Host` 开头的行，截取冒号后的值作为新主机名，调用 `BurpExtender.callbacks.getHelpers().buildHttpService(newHost, service.getPort(), service.getProtocol())` 创建新 service，再用 `makeHttpRequest(newService, message)` 发出。这样报文中的 Host 头与 TCP 目的地址同时指向 B 站，请求才会真正打到另一套系统。
- 原文用自写 IHttpListener 原型做了对照验证：仅在头文本里加 `Host: www.baidu.com` 时，Logger++ 显示目的地仍是原站；把 `makeHttpRequest` 换成基于新 host 构建的 service 后，Proxy History/Logger++ 中 Extender 发出的请求 URL 已经是 `http://www.baidu.com/...`，与原请求路径、body、其余头完全一致。
- 跨站越权测试的意义：A、B、C 是同一套系统的不同部署，账号体系各自独立。A 站管理员与 A 站普通用户的交叉测试不一定适用于 B 站（各站管理员配置不同，同一越权点有的站可以有的站不可以）；且通常拿不到 B 站管理员权限。用 A 站管理员凭证与 B/C 站普通用户凭证交叉测试，重合命中的越权点极可能是系统本身的通用越权漏洞。

## 触发条件

- 使用 legacy Burp Extender API 的 Java 插件（Auth Analyzer 为 Java 扩展），或具备 Jython 环境自写等价 IHttpListener 插件；需要能编译修改后的插件源码（作者已发布改版 auth-analyzer-plus）。
- 至少两个部署同一套系统的站点，手上拥有 A 站管理员账号与 B 站普通用户账号（Cookie/Session）。
- 两站账号体系独立、Cookie 不通用，这正是需要换 Cookie 且换目的站的原因。
- `buildHttpService` 沿用原 service 的 port/protocol；若 A、B 站的端口或协议（http/https）不同，需要按 B 站实际值调整，否则连接会失败或打错端口。

## 利用步骤

1. 安装 Auth Analyzer（或改版插件），在 Sessions 中新建会话并配置 Header(s) to Replace：`Host: www.b.com` 与 `Cookie: <B 站普通用户的 Cookie/Session>`。
2. 以 A 站管理员身份浏览 A 站，插件对经过的每个请求生成替换后的修改请求；改版插件检测到 Host 行时，用其值构建新 `IHttpService`，向 B 站发出相同 path/body 的请求。
3. 打开插件的 Compare View，对比 Original 与 Modified 响应：状态码、长度与 DIFFERENT/SIMILAR 标记。
4. 若 B 站普通用户能以 A 站管理员的会话访问到管理功能或他人数据，即证明存在跨站通用越权；再换 C 站用户 Cookie 复测，多个站点同时命中的点即可判定为系统级越权。
5. 排错：若只有 Host 头文本变化而 Logger++ 里目的 url 仍是原站，说明仍在用原 service，需检查 `makeHttpRequest` 的第一个参数是否换成了新构建的 service。

## PoC

```java
// 关键修改：在 RequestController 中替换 makeHttpRequest 使用的 service
String newHost = "";
for (String header : modifiedHeaders) {
    if (header.startsWith("Host")) {
        newHost = header.substring(header.indexOf(":") + 1).trim(); // 建议 trim，配置里通常是 "Host: www.b.com"
    }
}
IHttpService service = originalRequestResponse.getHttpService();
IHttpService newService = BurpExtender.callbacks.getHelpers()
        .buildHttpService(newHost, service.getPort(), service.getProtocol());
IHttpRequestResponse sessionRequestResponse =
        BurpExtender.callbacks.makeHttpRequest(newService, message);
```

自写 IHttpListener 原型验证同一原理：

```java
if (messageIsRequest) {
    IRequestInfo analyzeRequest = helpers.analyzeRequest(messageInfo);
    String request = new String(messageInfo.getRequest());
    byte[] body = request.substring(analyzeRequest.getBodyOffset()).getBytes();
    List<String> headers = analyzeRequest.getHeaders();
    // 删除原 Cookie/Host 头后加入替换值（示例为硬编码，实际由配置驱动）
    headers.removeIf(h -> h.startsWith("Cookie") || h.startsWith("Host"));
    headers.add("Cookie: new cookie");
    headers.add("Host: www.baidu.com");
    IHttpService service = messageInfo.getHttpService();
    byte[] newReq = callbacks.getHelpers().buildHttpMessage(headers, body);
    IHttpService newService = callbacks.getHelpers()
            .buildHttpService("www.baidu.com", service.getPort(), service.getProtocol());
    callbacks.makeHttpRequest(newService, newReq);
}
```

## 变体与关联

- 变体（反例）：只做头文本替换、不换 service —— 请求仍发往原站，可用于确认问题不在替换规则而在地址；这也是原版插件的固有限制。
- 变体：不魔改 Auth Analyzer 源码，而按同样的 service 重建思路自写 IHttpListener + ITab 插件，把 Host/Cookie 的替换值做成可配置项。
- 关联卡片：[[tools-burp-onescan-recursive-dir-scan-proxy-unauth-screen]]（越权/未授权批量初筛的另一条路线）；[[tools-burp-montoya-extension-skeleton-suite-tab-context-menu]]（自研插件骨架）。

## 检测与防御

- 本卡是测试侧技术；对防守方的含义是：同一套系统的多站点部署必须共享同一套服务端对象级鉴权与角色校验，不能依赖各站管理员配置或前端入口隐藏；审计时应把多站点差配视为越权排查重点。
- 检测特征：同一来源 IP 在短时间内对同一路径以不同身份 Cookie、不同 Host 高频重放，且请求头与 body 高度一致但认证态不同，可关联 WAF/审计日志告警。
- 修复方向：服务端对每次请求按当前会话重新校验对象归属与角色；统一多站点权限模型，避免同源代码在不同站点出现不同鉴权结果。
