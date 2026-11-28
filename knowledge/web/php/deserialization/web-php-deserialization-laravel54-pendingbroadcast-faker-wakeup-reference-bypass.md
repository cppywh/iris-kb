---
id: web-php-deserialization-laravel54-pendingbroadcast-faker-wakeup-reference-bypass
title: Laravel 5.4.* POP 链 PendingBroadcast→Faker Generator::__call→call_user_func_array，并用 R 引用 + Symfony CollectionConfigurator 析构写回对冲 Generator::__wakeup
type: scenario
domain: web
path: web/php/deserialization
technique: laravel54-pendingbroadcast-faker-wakeup-reference-bypass
aliases:
- Laravel 5.4 反序列化 POP 链
- PendingBroadcast __destruct dispatch
- Faker Generator __call call_user_func_array
- Generator __wakeup 置空 formatters
- R:3 引用写回 formatters
- CollectionConfigurator addCollection 对冲 wakeup
- Symfony RouteCollection 析构写回
tags:
- php
- laravel
- deserialization
- pop-chain
- faker
- symfony
- wakeup-bypass
- reference
- r-reference
- call-user-func-array
- rce
- gadget
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
affected_versions: Laravel 5.4.*（原文复现 laravel-5.4.30；PHP >= 5.6.4）
verification:
  verified_by: verifier-V797
  verified_at: '2026-11-15T03:14:34+08:00'
  notes: 已对照原文 content.md 与全部 45 图核对：06 PendingBroadcast::__destruct 的 events->dispatch(event)、09 Faker Generator::__call→format、13 format 中 call_user_func_array(getFormatter(method), arguments)、14 getFormatter 直接返回 formatters[key]、16 Generator::__wakeup 置 formatters=[]、17 Laravel 5.4 要求 PHP>=5.6.4、22/23 r 与 R 引用差异、25 SerializesModels 尝试1、30-32 尝试2、33 CollectionConfigurator 构造/destruct（parentConfigurator 注释 for GC control、addPrefix(rtrim(route->getPath(),'/'))、parent->addCollection(collection)）、34/39/40-42 RouteCollection::setPath/addCollection/all、43/44 弹记事本 Ho1L0w-By 与计算器、45 链梳理。卡内 PendingBroadcast→Generator::__call→call_user_func_array、R:3 别名指向第一个 RouteCollection->routes、wakeup 先清空后由 CollectionConfigurator::__destruct 写回、parentConfigurator 保活保证析构顺序、Route path '////' 使 addPrefix 提前返回等均与原文一致；dedup 对 web-php-deserialization-wakeup-reference-alias-bypass 为 related（该卡是 test 类极简原理示例，本卡是 Laravel 5.4 完整框架链），成立。按原文明确版本 Laravel 5.4.*（img43 URL 为 laravel-5.4.30，PHP>=5.6.4）已 set-versions。未验证点：PoC
    未本机复跑；『PHP5/7/8 均成立』为原理性表述未逐版本测试。
---

## 一句话结论

Laravel 5.4.* 依赖树里存在一条完整 POP 链：`PendingBroadcast::__destruct` 调用 `$this->events->dispatch($this->event)`，当 `events` 是 `Faker\Generator` 时触发 `__call('dispatch', [$event])` → `format()` → `call_user_func_array($this->getFormatter('dispatch'), [$event])`，`formatters['dispatch']` 可控为 `system` 即命令执行；但较新版本的 `Generator::__wakeup()` 会先把 `formatters` 置空。用 PHP 序列化的 `R:3` 让 `formatters` 与同一对象图里 `RouteCollection->routes` 数组成为同一块内存的别名，再让 `CollectionConfigurator::__destruct → RouteCollection::addCollection` 在 `__wakeup` 之后把 `['dispatch'=>'system']` 写回该数组，即可在对冲置空后恢复 `formatters`，完成 RCE。

## 原理

- **入口与 sink**：`Illuminate\Broadcasting\PendingBroadcast::__destruct()` 执行 `$this->events->dispatch($this->event)`；`events` 与 `event` 都只在构造函数赋值、可经反序列化任意设置。若 `events` 是没有 `dispatch` 方法的对象（如 `Faker\Generator`），PHP 调用 `__call($method='dispatch', $attributes=[$event])`，其实现转 `format('dispatch', [$event])` → `call_user_func_array($this->getFormatter('dispatch'), [$event])`；`getFormatter` 在 `isset($formatters['dispatch'])` 时直接返回该值，于是 `formatters['dispatch']='system'`、`event='calc.exe'` 即执行 `system('calc.exe')`。
- **为什么原链会被堵**：`Faker\Generator::__wakeup()` 执行 `$this->formatters = [];`，`unserialize` 时先恢复属性、再调用 `__wakeup`，因此直接把 `formatters` 序列化成 `['system']` 或 `['dispatch'=>'system']` 都会被清空，`getFormatter` 找不到键，链断。
- **R 引用语义**：PHP 序列化里 `R:n` 表示该属性与序列化流中第 n 个值共享同一 zval（引用别名），对任一名字赋值都会同时改变另一方。编号从顶层对象为 1 开始，按值出现顺序递增；本例把 `formatters` 手工改成 `R:3`，指向第一个 `RouteCollection` 对象的 `routes` 数组。
- **对冲时序**：`unserialize` 阶段 `Generator::__wakeup` 把 `formatters` 置 `[]`，由于别名关系，`RouteCollection->routes` 也被清成 `[]`；`unserialize` 返回后对象析构开始，顶层 `CollectionConfigurator::__destruct` 先执行 `$this->collection->addPrefix(...)`（`route->path='////'` 被 trim 成空串，提前 return），再执行 `$this->parent->addCollection($this->collection)`；`addCollection` 遍历 `collection->routes`（仍为 `['dispatch'=>'system']`）并执行 `$this->routes['dispatch'] = 'system'`，写入的正是被别名共享的那块内存，于是 `formatters` 在 `__wakeup` 之后被重新填回 `['dispatch'=>'system']`。
- **析构顺序保证**：`CollectionConfigurator` 用 `parentConfigurator` 属性持有 `PendingBroadcast`（源码注释即 for GC control），使 `PendingBroadcast` 的引用计数在 `CollectionConfigurator` 析构完成前不归零；因此 `CollectionConfigurator` 的写回先发生，`PendingBroadcast::__destruct` 的 `dispatch` 后发生，sink 读到的已是恢复后的 `formatters`。
- **为什么不依赖 CVE-2016-7124**：该技巧不改属性个数、不触发解析器异常，只利用对象生命周期与引用语义；对所有支持 `R` 引用的 PHP 5/7/8 版本成立。

## 触发条件

- 应用使用 Laravel 5.4.*（依赖含 `laravel/framework`、`fzaninotto/faker`、`symfony/routing`），且存在对用户输入调用 `unserialize()` 的入口。
- 目标版本的 `Faker\Generator` 含把 `$formatters` 置空的 `__wakeup()`（原文环境即如此），否则直接构造 `formatters` 即可，不必对冲。
- 目标类可被 Composer 自动加载，且没有针对这些类的反序列化黑名单。
- 序列化字符串可按入口过滤要求调整（原文入口直接取 GET 参数 `test`）。

## 利用步骤

1. 确认 Laravel 版本与反序列化入口；确认 `PendingBroadcast`、`Faker\Generator`、Symfony `CollectionConfigurator`/`RouteCollection`/`Route` 均存在。
2. 构造对象图：顶层 `CollectionConfigurator`；`parent`/`collection` 均为 `RouteCollection`，其 `routes=['dispatch'=>'system']`；`route` 为 path `'////'` 的 `Route`（使 `addPrefix` 提前返回）；`parentConfigurator` 为 `PendingBroadcast`，其中 `events` 为 `Faker\Generator`、`event` 为待执行命令。
3. 序列化后把 Generator 的 `formatters` 数组片段替换为 `R:3;`（指向第一个 RouteCollection 的 `routes` 数组），并按实际长度校正序列化串中的长度/属性数字段。
4. 提交 payload 触发 `unserialize`，`__wakeup` 清空后由 `CollectionConfigurator` 析构写回，`PendingBroadcast` 析构执行命令。

## PoC

```php
// 生成端核心结构（属性名按实际可见性加 \0*\0 前缀）
$cc = new Symfony\Component\Routing\Loader\Configurator\CollectionConfigurator();
$cc->parent = new Symfony\Component\Routing\RouteCollection();
$cc->parent->routes = ['dispatch' => 'system'];
$cc->collection = new Symfony\Component\Routing\RouteCollection();
$cc->collection->routes = ['dispatch' => 'system'];
$cc->route = new Symfony\Component\Routing\Route('////');
$cc->parentConfigurator = new Illuminate\Broadcasting\PendingBroadcast();
$cc->parentConfigurator->events = new Faker\Generator();
$cc->parentConfigurator->event = 'calc.exe';

$s = serialize($cc);
// 把 Faker formatters 的序列化数组替换为 R:3：
// a:1:{i:0;s:7:"useless";}  →  R:3;
// 再按实际长度修正受影响字段后 URL 编码提交
```

```http
GET /?test=<payload> HTTP/1.1
Host: target
```

原文复现弹出计算器/记事本，证明 `system` 被调用。

## 变体与关联

- 若目标 `Faker\Generator` 没有 `__wakeup` 置空，可直接把 `formatters` 序列化为 `['dispatch'=>'system']`，无需 R 引用与 Symfony 写回 gadget。
- 写回 gadget 可替换为任何「析构时向某个属性数组/标量赋值」的类；只要该属性与 `formatters` 用 `R` 别名绑定即可。
- 通用技巧见 [[web-php-deserialization-wakeup-reference-alias-bypass]]（同一 R 引用绕 wakeup 原理的极简示例）；本条是其「跨对象析构写回 + 框架现成 gadget」版本。
- 关联：[[web-php-deserialization-premature-destruct-bypass]]、[[web-php-deserialization-wakeup-property-count-bypass]]（其它 wakeup 绕过思路）。

## 检测与防御

- 防御：禁止对用户输入 `unserialize`，改用 JSON 等无对象的数据格式；必须使用时用 `allowed_classes` 白名单，封禁 `PendingBroadcast`、`Faker\Generator`、Symfony 路由配置器等 gadget 类。
- 审计：搜索 `__destruct`→`__call`→`call_user_func_array` 的组合；关注 `getFormatter` 一类「formatters 映射到可调用函数」的设计。
- 检测：序列化串中出现 `R:`/`r:` 引用、`PendingBroadcast`、`Faker\Generator`、`CollectionConfigurator`；请求参数含 URL 编码的 `O:`/`C:` 结构。
- 加固：升级 Laravel/Faker/Symfony 依赖，开启 `unserialize_callback_func` 或禁用相关魔术方法链；WAF 拦截序列化对象串。
