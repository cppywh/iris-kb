---
id: web-java-deser-hessian-dubbo-generic-method-name-invoke-bypass
title: Dubbo 2.7.7–2.7.8 Hessian 修复绕过（CVE-2020-11995）：方法名改成 $invoke/$invokeAsync/$echo 通过 isGenericCall 方法名检查
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: dubbo-generic-method-name-isgenericcall-bypass
aliases:
- CVE-2020-11995
- $invoke 绕过
- isGenericCall 绕过
- $invokeAsync
- $echo
- Dubbo 泛化调用绕过
tags:
- java
- dubbo
- hessian
- deserialization
- bypass
- generic-invocation
- cve
cve:
- CVE-2020-11995
severity: critical
confidence: medium
status: verified
affected_versions: Dubbo 2.7.0–2.7.8、2.6.0–2.6.8、所有 2.5.x（原文影响版本；补丁在 2.7.7，2.7.9 增加参数类型描述校验）
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V842
  verified_at: '2026-11-16T03:29:21+08:00'
  notes: 已对照原文与49张图核对；isGenericCall仅比较$invoke/$invokeAsync(图18)、isEcho(图19)、2.7.9增加参数类型描述校验(图21)与卡片一致；PoC未执行
---

## 一句话结论

2.7.7 修复 CVE-2020-1948 时，在参数类型数组为空（`pts == EMPTY_CLASS_ARRAY`）的分支里用 `isGenericCall`/`isEcho` 判断是否允许泛化调用，但这两个函数只比较方法名：`$invoke`、`$invokeAsync`、`$echo`。攻击者把 Dubbo 请求里的方法名改成这三个之一，就能通过修复后的检查，同时仍使用攻击者自定义的参数类型描述和恶意 Map 参数，Hessian 照常反序列化 gadget，从而绕过 CVE-2020-1948 的补丁。

## 原理

- CVE-2020-1948 修复后的 `DecodeableRpcInvocation.decode` 逻辑（原文截图）：
  ```java
  if (pts == DubboCodec.EMPTY_CLASS_ARRAY) {
      if (!RpcUtils.isGenericCall(desc, this.getMethodName()) && !RpcUtils.isEcho(desc, this.getMethodName())) {
          throw new IllegalArgumentException("Service not found:" + path + ...);
      }
      pts = ReflectUtils.desc2classArray(desc);
  }
  ```
- `RpcUtils.isGenericCall` 只判断 `"$invoke".equals(method) || "$invokeAsync".equals(method)`；`isEcho` 只判断 `"$echo".equals(method)`，都不校验 `desc`（参数类型描述）是否符合泛化调用的固定签名。
- 因此方法名填 `$invoke` 后，即便 `desc` 是 `Ljava/util/Map;`、参数是攻击者构造的恶意 Map，检查也放行；后续 `pts = desc2classArray(desc)` 与 Hessian 参数反序列化仍按攻击者数据执行，触发 HashMap/Map 的 hashCode/equals gadget 链。
- 2.7.9 的进一步修复给 `isGenericCall` 增加了参数类型描述校验：`parameterTypesDesc` 必须等于 `Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/Object;`（泛化调用 `$invoke` 的固定签名），从方法名 + 参数描述两层同时约束。
- 与另一条绕过路径的区别：`pts` 非空（正常接口方法带参数）时整个白名单分支被跳过，那是 `pts != EMPTY_CLASS_ARRAY` 的盲区；本卡是 `pts` 为空时利用方法名检查本身过于宽松。

## 触发条件

- Dubbo 2.7.0–2.7.8、2.6.0–2.6.8 或 2.5.x（原文影响版本）。
- Provider 使用 dubbo 原生协议（Hessian2），端口可达。
- 请求中的方法名可被攻击者任意指定（原始 TCP 构造 Hessian 请求，而非经正常泛化调用 SDK）。
- 目标 classpath 存在可用 gadget（如 CommonsCollections、Rome 等）。

## 利用步骤

1. 以 CVE-2020-1948 的 PoC 为基础（Dubbo 协议头 + Hessian2 方法参数反序列化）。
2. 把 `out.writeUTF("<方法名>")` 改成 `$invoke`、`$invokeAsync` 或 `$echo` 之一。
3. 参数类型描述仍填 `Ljava/util/Map;`，参数写入恶意 Map（如 Rome `EqualsBean/ToStringBean` + `JdbcRowSetImpl`）。
4. 发送到 provider 的 20880 端口；修复后的 `isGenericCall` 返回 true，参数被反序列化，触发 gadget。

## PoC

```java
// 在 CVE-2020-1948 的 Hessian2 请求构造中改写方法名
out.writeUTF("org.apache.dubbo.samples.basic.api.DemoService");
out.writeUTF("0.0.0");
out.writeUTF("$invoke");   // 或 $invokeAsync、$echo
out.writeUTF("Ljava/util/Map;");
out.writeObject(s);        // 恶意 Map（Rome EqualsBean/ToStringBean -> JdbcRowSetImpl）
out.writeObject(new HashMap());
```

## 变体与关联

- 同类修复绕过：`pts` 非空时白名单分支整体被跳过（正常接口方法带 Object 参数），见关联卡 [[web-java-deser-hessian-dubbo-pts-emptyclassarray-filter-bypass]]。
- 原始漏洞：[[web-java-deser-hessian-dubbo-provider-argument-deserialization-rce]]（CVE-2020-1948）。
- 后续泛化调用利用面：[[web-java-deser-hessian-dubbo-generic-filter-realize-deserialization]]（CVE-2021-30179）。
- 变体：方法名 `$echo` 走回声调用分支，行为与 `$invoke` 类似；不同版本 isGenericCall 的判断名单可能略有差异。

## 检测与防御

- 检测：Dubbo provider 收到方法名为 `$invoke`/`$invokeAsync`/`$echo` 且参数类型描述不是泛化调用固定签名（`Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/Object;`）的请求；请求体中含 Hessian gadget 类名；随后出现 JNDI/命令执行行为。
- 修复：升级到 2.7.9+（同时校验方法名与参数类型描述）；不要只按方法名放行泛化调用。
- 加固：对 Dubbo 反序列化启用类白名单（`serialization.security.check` / SerializerFactory 级拦截）；限制 Dubbo 端口暴露；限制出站 JNDI。
