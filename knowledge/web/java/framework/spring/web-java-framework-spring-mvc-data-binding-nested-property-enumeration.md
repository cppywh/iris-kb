---
id: web-java-framework-spring-mvc-data-binding-nested-property-enumeration
title: Spring MVC 数据绑定嵌套属性遍历：从控制器模型类枚举可达 getter/setter 属性路径（探测工具）
type: scenario
domain: web
path: web/java/framework/spring
technique: spring-mvc-databinding-nested-property-enumeration
aliases:
- BeanWrapperImpl 嵌套属性遍历
- getPropertyAccessorForPropertyPath 探测
- struts-tester.jsp 改造
- Spring 参数绑定属性枚举
- nestedPropertyAccessors 枚举
tags:
- java
- spring
- spring-mvc
- data-binding
- classloader
- recon
- gadget-selection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V834
  verified_at: '2026-11-15T22:36:00+08:00'
  notes: 已对照原文全文与20张图核对：getPropertyAccessorForPropertyPath 递归切分、中间层仅需 getter/末段 setter、struts-tester.jsp 改造为控制器入参模型类、BeanWrapperImpl+私有字段反射取值、仅打印带 setter 属性（图14-16 collect 输出）、JDK9 WAR ParallelWebappClassLoader 有 getResources 而 Spring Boot AppClassLoader 无、JDK8 无 module 且 classLoader/protectionDomain 被 CachedIntrospectionResults 过滤（图12/18）、补丁仅放行 name/*Name（图19）均与图文一致。未验证点：未在 JDK9 环境实际运行该工具，工具完整源码为外链 struts-tester.jsp；原文『影响范围 JDK>=9、springMVC 全版本』属同文 Spring4Shell 主链（已由既有卡覆盖），本卡为探测技术故不设 affected_versions。
---

## 一句话结论

把 Struts2 的 struts-tester.jsp 改造成以控制器方法入参类为起点，复用 `AbstractNestablePropertyAccessor.getPropertyAccessorForPropertyPath()` 递归调用 getter 的能力，即可批量枚举从该模型类出发所有「可读且带 setter」的嵌套属性路径并用 `BeanWrapperImpl` 反射读出属性值，从而在打 Spring MVC 参数绑定类漏洞（如 `class.module.classLoader...`）前快速定位真正可达的利用路径。

## 原理

- Spring MVC 的 `WebDataBinder` 沿属性路径绑定：`getPropertyAccessorForPropertyPath()` 在第一个 `.` 处切分，`getNestedPropertyAccessor(第一段)` 调用该属性的 getter 取得对象并包装成新的 `BeanWrapperImpl`，再对剩余路径递归；因此**中间每一段只需要 getter 可读**，最后一段才需要 setter 写入。
- `CachedIntrospectionResults` 初始化时会缓存 bean 的 `PropertyDescriptor`（含 `class` 属性）。利用这一点可以从任意模型类的 `class` 出发，沿 `getClass() → getModule() → getClassLoader() → getResources() → getContext() → getParent() → getPipeline() → getFirst()` 逐层展开。
- 枚举工具的思路：递归遍历 getter，把「有 setter 的嵌套属性」连同当前值、类型打印出来（只有 getter 的属性不打印，因为没有覆盖价值）。属性值通过反射调用受保护的 `getPropertyAccessorForPropertyPath(propertyName)` 得到对应 `BeanWrapperImpl`，再对 `wrappedInstance` 做私有字段反射取值；取不到值的即说明该路径不是合法 bean 属性。
- 环境差异决定链能不能走通：JDK 9 + Spring MVC(WAR) 的 classloader 是 Tomcat `ParallelWebappClassLoader`，有 `getResources()`；Spring Boot 的 `AppClassLoader` 没有 `getResources()`；JDK 8 没有 `module`，且 `classLoader`/`protectionDomain` 属性在 `CachedIntrospectionResults` 中被过滤，枚举时连属性值都读不到。这正好解释了 Spring4Shell 需要 JDK >= 9 的原因。

## 触发条件

- 已定位一个把请求参数绑定到自定义类（非 String/int 等基础类型）的控制器方法。
- 需要能在目标应用上下文内运行该 JSP/代码（本地复现环境、源码审计，或已获得 JSP 落地能力后的后渗透探测）。
- JDK/Tomcat 组合决定 `class` 之后可用哪条 classloader 链。

## 利用步骤

1. 从控制器方法签名拿到入参模型类（如 `UserInfo`）。
2. 取 struts-tester.jsp，把 `initarget` 初始化为该模型类实例。
3. 以 `class` 等属性为前缀递归遍历 getter，打印所有带 setter 的嵌套属性路径、当前值与类型。
4. 对每个候选路径用 `getPropertyAccessorForPropertyPath` 取值验证：能取到值的是真实 bean 属性，取不到则淘汰；私有字段与 getter 对不上时默认按私有字段反射。
5. 在结果中筛选可写入危险 setter 的路径（如 `...pipeline.first.pattern`），转入具体利用链。

## PoC

文章给出的取值片段（`applyGetChain` 与 `invoke` 为工具内反射辅助方法）：

```java
UserInfo initarget = new UserInfo();
Object target = applyGetChain(initarget, poc); // 沿 getter 链遍历

BeanWrapperImpl bw = new BeanWrapperImpl(this.initarget);
String propertyName = poc + "." + fieldName;
BeanWrapperImpl bwl = (BeanWrapperImpl) invoke(bw, "getPropertyAccessorForPropertyPath", propertyName);
Object v = getFieldValue(bwl.getWrappedInstance(), fieldName);
value = v.toString();
type = v.getClass().getName();
```

在 JDK 9 + Spring MVC 环境下，输出包含 `class.module.classLoader.resources.context.parent.pipeline.first.pattern = %h %l %u %t "%r" %s %b (java.lang.String)` 一类路径，可直接确认 AccessLogValve 写日志链可达。

## 变体与关联

- 同一枚举方法适用于其他依赖嵌套属性绑定的框架漏洞排查（如 CVE-2010-1622 的 `class.classLoader.URLs`）。
- 与 Spring4Shell 主链的关系：枚举是选路/验证步骤，实际写马见 [[web-java-framework-spring-cve-2022-22965-accesslogvalve-webshell]]。
- 对 Struts2 场景，可保留原始 struts-tester.jsp 并替换模型类。

## 检测与防御

- 生产环境不应存在可上传/可访问的测试 JSP；发现遍历属性的 JSP（输出大量 `class.module.classLoader...` 路径）视为攻击侦察。
- 参数绑定使用 DTO 白名单，`@InitBinder` 禁用 `class.*`/`Class.*` 字段；升级 Spring 到修复版本后，`class` 下仅允许 `name`/`*Name` 类 String 属性。
- 只读绑定（`setAllowedFields`）比黑名单更稳。
