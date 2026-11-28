---
id: web-generic-sqli-jizhicms-frphp-route-raw-param-murl
title: 极致CMS/FrPHP 路由把原始请求数组直传控制器方法：murl/html_classtype 等方法的 ID 未过滤进 SQL
type: scenario
domain: web
path: web/generic/sqli
technique: jizhicms-frphp-route-raw-param-method-sqli
aliases:
- FrPHP 路由注入
- 极致CMS 前台注入
- murl SQL 注入
- html_classtype 注入
- 控制器方法参数未过滤
tags:
- php
- jizhicms
- frphp
- sqli
- cms-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V845
  verified_at: '2026-11-16T05:07:03+08:00'
  notes: 已对照原文正文核对：路由  = new $controller($param) 与 $dispatch->$actionName($param) 双通路、frparam 无参返回原始 $_data、format_param/SafeFilter 过滤链均与截图一致（img55/56）；原文明确点名 Home/c/Homecontroller::murl() 与 A/c/indexcontroller murl()/html_classtype()/html_molds() 的 ID 未过滤进 SQL，卡片方法清单一致。注意：img/57、img/58（应为 murl 代码截图）与 img/56 字节相同（md5 一致），sink 代码本身未能从本地图片逐行核对，故依据正文文字判定，原文亦无请求 PoC（卡片已注明）。affected_versions 未设置：原文仅显示审计实例 FrPHP_VERSION 2.1/web_version 1.9.5，非明确受影响区间。dedup 复核：唯一 duplicate 为卡片自身 self-match，tuzicms 等候选均不同 CMS/sink。
---

## 一句话结论

FrPHP 的路由在分发时把合并后的原始请求数组同时用于「构造控制器（存入 `_data`，需显式调用 `frparam()` 才过滤）」和「直接作为方法实参 `$dispatch->$actionName($param)` 调用」，控制器里任何带形参、又把形参拼进 SQL 的方法（极致CMS 的 `Home/c/Homecontroller::murl()`、`A/c/indexcontroller::murl()/html_classtype()/html_molds()`）都构成前台 SQL 注入，且不需要经过 `frparam()` 的过滤链。

## 原理

- **两条取参通路**：FrPHP 路由末尾 `$dispatch = new $controller($param); $dispatch->$actionName($param);`。构造函数把 `$param` 存进 `$this->_data`，业务代码要取参得调用 `frparam()`（内部走 `format_param` 做 `htmlspecialchars`/`addslashes`/SafeFilter）；但方法调用同时把**未过滤的 `$param` 数组**作为实参直接传入，只要控制器方法声明了形参并直接使用，过滤就被绕过。
- **$param 的来源**：路由先 `parse_str` 解析 query 写入 `$_GET`，再按路由 method 合并 `$_GET/$_POST/$_REQUEST` 得到 `$param`；攻击者可控其中任意键值，包括数组形式。
- **sink 形态**：文章定位到的 `murl()` 等方法把方法入参中的 ID 直接拼进 SQL 执行（如按 ID 查栏目/模型记录），未经过 `format_param`；同一套分发逻辑导致多个控制器方法重复出现同类问题，属于框架级设计缺陷而非单点笔误。
- **为什么 `frparam()` 救不了**：`frparam($str=null)` 在 `$str===null` 时直接 `return $this->_data`（原始数组）；即使业务代码调用 `$this->frparam()` 后再取字段，取到的仍是未过滤值。真正过滤发生在传入 `$str` 并按 `int` 类型走 `format_param` 时，而方法形参通路根本不经过这一步。

## 触发条件

- 目标为使用 FrPHP 的极致CMS（文中源码为 FrPHP 2.1 / 极致CMS 1.9.5 结构，`jz_` 表前缀、`jizhicms` 目录）。
- 访问的控制器方法带形参且把形参值拼进 SQL；文章点名 `Home/c/Homecontroller::murl()`、`A/c/indexcontroller::murl()`、`html_classtype()`、`html_molds()`。
- 前台无需登录（这些控制器不继承带会员鉴权的 CommonController 时）。

## 利用步骤

1. 审计路由：确认 `FrPHP::run()` → `route()` 中 `$dispatch->$actionName($param)` 直接传原始数组。
2. 在控制器目录 `Home/c`、`A/c` 搜索带形参的方法，跟踪形参是否进入 `M(...)->find()/query()` 等 SQL 调用。
3. 按方法对应的 URL 路由（如 `/Home/murl/...`、`/index/murl/...`）构造请求，把注入 payload 放进对应参数位置（GET/POST 均可，取决于路由 method 配置）。
4. 用报错/时间盲注确认（文章未给具体请求样例，只给出代码位置与未过滤路径）。

## PoC

无原文 PoC（文章仅标注漏洞方法：`Home/c/Homecontroller::murl()`、`A/c/indexcontroller::murl()/html_classtype()/html_molds()`，未附请求包）。审计验证思路：给该方法形参传入 `1' AND SLEEP(5)-- -` 类 payload，观察响应时间/报错差异。

## 变体与关联

- 与同 CMS 的留言 INSERT 注入（`comment` 控制器 `add()`，见关联卡）区别：本卡是「路由方法实参未过滤」导致 SELECT 类注入，后者是「模型字段白名单 + frparam 无参原样返回」导致 INSERT 注入，触发参数与 sink 均不同。
- 与通用 PHP 框架「方法参数自动注入未过滤」类问题同源：路由层把请求数组既当过滤前数据源又当方法实参，是审计 FrPHP 系 CMS 的通用切入点。

## 检测与防御

- 修复：控制器方法内对形参强制走 `format_param`/参数化查询；路由分发不要直接把原始 `$param` 作为方法实参，或在分发前对 `$param` 统一过滤。
- 检测：WAF 对栏目/模型相关路由参数中的 SQL 关键字与布尔/时间盲注特征告警；审计时重点看 `$dispatch->$actionName($param)` 与控制器形参签名。

## 局限与不确定性

- 原文为 CMS 通读+漏洞笔记，SQL 注入 1 部分未给出完整请求与回显截图；具体方法的 SQL 语句细节需按目标源码复核，confidence medium。
