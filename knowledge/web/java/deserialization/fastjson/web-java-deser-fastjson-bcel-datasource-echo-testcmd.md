---
id: web-java-deser-fastjson-bcel-datasource-echo-testcmd
title: Fastjson 不出网回显：BCEL ClassLoader + Tomcat/MyBatis 数据源加载回显类，Testcmd 头把命令输出写回响应
type: scenario
domain: web
path: web/java/deserialization/fastjson
technique: fastjson-bcel-datasource-echo-testcmd
aliases:
- fastjson SpringEcho
- fastjson TomcatEcho
- fastjson ibatis 回显
- Testcmd 头回显
- BCEL 回显类
tags:
- web
- java
- fastjson
- deserialization
- bcel
- echo
- no-egress
- datasource
- mybatis
- tomcat
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V730
  verified_at: '2026-11-14T05:23:38+08:00'
  notes: 已对照原文与图09-13核对：BasicDataSource driverClassLoader=BCEL ClassLoader + driverClassName=216BCEL216 触发计算器（图12，响应500 SQLException class '...'）、c3p0 e/f 结构触发计算器（图09，JSONException set property error）、ibatis UnpooledDataSource payload 带 Testcmd:ls 回显目录列表（图13）、JRE8 MarshalOutputStream 写 /tmp/dest.txt 与 commons-io ReaderInputStream 变体均与原文一致（worker notes 中图09/13 标反：实为 img09=c3p0、img13=Testcmd）。已修正：把同文章 TemplatesImpl 一节的 Spring 内存马 /shell?cmd=ifconfig 从本卡步骤剥离；java.lang.Class 预置说明标注为背景知识（原文此节未标 fastjson 版本）。与既有 basicdatasource-bcel-no-egress 卡边界成立：既有卡为盲打执行，本卡为回显类+Testcmd 头与 MyBatis 非 Tomcat 数据源变体；原文未给回显类源码与版本区间，未设 affected_versions。
---

## 一句话结论

Fastjson 盲打且目标不出网时，可用 `$$BCEL$$` 字节码配合 Tomcat `BasicDataSource` 或 MyBatis `UnpooledDataSource` 的 driver 属性，让 BCEL ClassLoader 在内存中定义"回显类"；回显类从当前请求取 `Testcmd` 头作为命令，执行后把结果写进本次 HTTP 响应。文章按中间件给出 SpringEcho、Tomcat（BasicDataSource）与 ibatis（WebLogic/JBoss 等非 Tomcat 且引入 mybatis）三套 payload，并用 `Testcmd:ls` 成功回显目录；原文未展开回显类源码，具体执行体需按所用回显工具适配。

## 原理

- **加载通道**：Tomcat 的 `org.apache.tomcat.dbcp.dbcp2.BasicDataSource` 在初始化连接池时对 `driverClassName` 执行 `Class.forName(driverClassName, true, driverClassLoader)`；MyBatis 的 `org.apache.ibatis.datasource.unpooled.UnpooledDataSource` 也有 `driver` 与 `driverClassLoader` 属性并做同样加载。把 `driverClassLoader` 设为 `com.sun.org.apache.bcel.internal.util.ClassLoader`、driver 名设为 `$$BCEL$$<Utility.encode(classBytes, true)>`，BCEL ClassLoader 会在本地解码并 `defineClass`，无需出网。
- **回显类**：BCEL 载荷不是"执行一次就退出"的类，而是取当前请求/响应的回显类，使命令输出能写回本次响应。文章未给出回显类源码，只按场景命名与载荷结构区分：SpringEcho 面向 Spring 环境（可推断依赖请求上下文，如 RequestContextHolder）；Tomcat 回显走 BasicDataSource 加载；ibatis 回显面向 WebLogic/JBoss 等非 Tomcat 中间件且要求 classpath 有 mybatis。回显类从 `Testcmd` 请求头取命令并在本次响应写出结果（文章实测 `Testcmd:ls` 返回目录列表）。
- **Payload 结构**：
  - SpringEcho / ibatis：外层 `com.alibaba.fastjson.JSONObject`，用 `name` 中的 `java.lang.Class` `val` 预置 `UnpooledDataSource`，`c` 中再以 `@type` 实例化 `UnpooledDataSource`，`key` 与 `driverClassLoader` 都指向 BCEL ClassLoader，`driver` 为 `$$BCEL$$...`。
  - Tomcat：先用 `java.lang.Class` 预置 `BasicDataSource` 与 BCEL ClassLoader，再以 `@type` 实例化 `BasicDataSource`，`driverClassLoader` 为 BCEL ClassLoader，`driverClassName` 为 `$$BCEL$$...`。
- **为什么用 `java.lang.Class` 预置**：背景知识——fastjson 1.2.47 等版本中 `java.lang.Class` 的 `val` 会把类写入 mappings 缓存，后续 `@type` 引用可绕过 AutoType 检查；同时保证数据源类先被加载（原文此节未标注 fastjson 版本，该解释不来自原文）。
- **与盲打命令执行的差别**：BCEL 直接执行静态块的类不产生 HTTP 输出；回显类把执行结果绑定到本次请求的 response，适合 Web 入口的一次性 RCE 场景，不需要 DNS/文件落地。

## 触发条件

- fastjson `@type` 可控（旧版本 AutoType 开放或存在类缓存/期望类绕过），且能走到数据源属性设置。
- 目标 classpath 有 `org.apache.tomcat.dbcp.dbcp2.BasicDataSource`（Tomcat）或 `org.apache.ibatis.datasource.unpooled.UnpooledDataSource`（mybatis）。
- JDK 内置 `com.sun.org.apache.bcel.internal.util.ClassLoader` 可用（JDK <= 8u251）。
- 响应尚未提交，回显类能取到当前请求上下文（Spring RequestContextHolder 已绑定 / Tomcat 请求线程 / 目标中间件对应机制）。
- 请求可带自定义头 `Testcmd`。

## 利用步骤

1. 编译回显类（按目标中间件选择 SpringEcho/TomcatEcho/ibatis 版本），构造器读取 `Testcmd` 头执行命令并写入 response。
2. 用 `com.sun.org.apache.bcel.internal.classfile.Utility.encode(bytes, true)` 生成 BCEL 字符串，拼 `$$BCEL$$` 前缀。
3. 按目标依赖拼 payload：
   - Spring/mybatis：`JSONObject` + `java.lang.Class` 预置 `UnpooledDataSource` + `driver`=BCEL 串 + `driverClassLoader`/`key`=BCEL ClassLoader。
   - Tomcat：`java.lang.Class` 预置 `BasicDataSource` 与 BCEL ClassLoader + `driverClassName`=BCEL 串。
4. 发送 POST，JSON 体为 payload，请求头带 `Testcmd: whoami`（或 `ls`/`ifconfig`）。
5. 在 HTTP 响应中读取命令输出；文章实测 `Testcmd:ls` 返回目录列表（同文章 TemplatesImpl 一节的 Spring Controller 内存马 `/shell?cmd=ifconfig` 属于另一条链，不在本卡范围）。

## PoC

```json
// Spring / mybatis 结构（$$BCEL$$ 载荷省略）
{"x":{{"@type":"com.alibaba.fastjson.JSONObject","name":{"@type":"java.lang.Class","val":"org.apache.ibatis.datasource.unpooled.UnpooledDataSource"},"c":{"@type":"org.apache.ibatis.datasource.unpooled.UnpooledDataSource","key":{"@type":"java.lang.Class","val":"com.sun.org.apache.bcel.internal.util.ClassLoader"},"driverClassLoader":{"@type":"com.sun.org.apache.bcel.internal.util.ClassLoader"},"driver":"$$BCEL$$<encode>"}}:"a"}}
```

```json
// Tomcat 结构
{"a":{"@type":"java.lang.Class","val":"org.apache.tomcat.dbcp.dbcp2.BasicDataSource"},"b":{"@type":"java.lang.Class","val":"com.sun.org.apache.bcel.internal.util.ClassLoader"},"c":{"@type":"org.apache.tomcat.dbcp.dbcp2.BasicDataSource","driverClassLoader":{"@type":"com.sun.org.apache.bcel.internal.util.ClassLoader"},"driverClassName":"$$BCEL$$<encode>"}}
```

```http
POST /fastjson HTTP/1.1
Host: target
Content-Type: application/json
Testcmd: ls

<上述 JSON 体>
```

## 变体与关联

- 变体：把回显类换成内存马（注册 Controller/Filter），把一次性回显升级为持久控制；文章模板内存马一节另见 Spring Controller 注册。
- 变体：Tomcat 之外还可尝试 `commons-dbcp2`、H2 `JdbcDataSource` 等同样带 driver classloader 属性的数据源；不同中间件需匹配对应回显类。
- 关联：[[web-java-deser-fastjson-basicdatasource-bcel-no-egress]]（BCEL + BasicDataSource 的加载原理与盲打执行）、[[web-java-deser-fastjson-1247-class-cache-bypass]]（`java.lang.Class` 预置类绕过 AutoType）、[[web-java-framework-spring-requestcontextholder-cmd-header-echo]]（Spring 回显执行体）、[[web-java-component-tomcat8-echo-chain-requestgroupinfo-getnote-writer]]（Tomcat 回显原理）。
- 边界：JDK 8u251+ 不含内置 BCEL、数据源类不在 classpath、响应已提交、回显类与中间件不匹配、fastjson 版本已修复 AutoType 时失效；文章未给出回显类源码与版本区间，复现需自行适配。

## 检测与防御

- 检测：请求体含 `$$BCEL$$`、`driverClassName`/`driver` 与 `driverClassLoader` 组合、`java.lang.Class` 预置数据源类名；自定义头 `Testcmd` 或响应中出现命令输出（whoami/ls/ifconfig 结果）。
- 防御：升级 fastjson 并开启 SafeMode；禁用 AutoType；移除/升级 JDK 内 BCEL（8u251+）；限制数据源类在 classpath 的可达性；对响应中异常命令输出与请求体特征做 WAF 检测。
