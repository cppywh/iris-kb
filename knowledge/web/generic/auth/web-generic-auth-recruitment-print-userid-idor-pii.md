---
id: web-generic-auth-recruitment-print-userid-idor-pii
title: 招聘平台报名表/准考证打印页按 userId 取数：改路径 ID 水平越权，未授权读他人身份证等 PII
type: scenario
domain: web
path: web/generic/auth
technique: print-page-userid-path-idor
aliases:
- 招聘系统水平越权
- showResume 越权
- examCard 疑未授权
- 准考证越权打印
- userId 路径越权
- 越权查看报名表
- 打印功能越权
tags:
- idor
- broken-access-control
- horizontal-privilege-escalation
- authorization
- pii
- recruitment
- unauthenticated
- path-parameter
- enumeration
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V723
  verified_at: '2026-11-14T03:26:36+08:00'
  notes: 已对照原文与 11 张截图核对：showResume/userId/3801(本人)→1000(周某) 与 examCard/userId/1000 准考证均回显他人姓名、身份证号等 PII，findsomething 的 IncompletePath 列表与卡内路径一致。已把「原文称准考证页无需登录」修正为原文仅称一处未授权(疑指 examCard)，截图请求带 PHPSESSID，卡内标注需复测；未做删除 Cookie 对照
---

## 一句话结论

招聘网站把「查看/打印报名表、准考证」做成 `/Home/Job/showResume/userId/<id>`、`/Home/Job/examCard/userId/<id>` 这类只带对象 ID 的页面，服务端按 URL 里的 userId 直接查库渲染，不校验该记录是否属于当前登录用户（原文在 findsomething 后另称站点存在一处未授权，疑指准考证接口，但截图请求仍带 PHPSESSID，需复测）；把 userId 从 3801 改成 1000 就能看到他人的报名表/准考证，泄露姓名、身份证号、学历、政治面貌等 PII。

## 原理

- **对象级授权缺失（IDOR/BOLA）**：系统只做了「是否登录」的认证层判断，没有做「这条记录是否属于当前用户」的对象级授权。页面参数 userId 就是数据库主键，谁传哪个 ID 就查哪个用户。
- **打印/导出页绕过了列表页的权限过滤**：简历列表往往按当前会话过滤，但「打印报名表」「打印准考证」被单独实现成按 userId 重查完整记录再服务端渲染（表格里直接放身份证号等字段），这类页面常复用同一套模板、由不同控制器渲染，授权中间件没有覆盖到。
- **参数在前端可见、可枚举**：页面上只显示当前用户的链接，但 URL 里的数字 userId 可随意编辑；自增数字也让批量枚举成本极低。
- **未登记路由扩大攻击面**：用 findsomething 之类工具从 JS/路由残留中提取出 `Home/Api/doRegist`、`forgetPwd`、`getUserInfo`、`Home/Job/examCard/{userId}/`、`Home/Job/showResume/{userId}/` 等路径，发现与报名表同模式的准考证打印接口，横向复制越权手法。
- **为什么截图表单成立**：`showResume/userId/3801` 与 `showResume/userId/1000` 渲染出不同考生的「公开招聘人员报名表」（姓名、身份证号、学历、毕业院校、政治面貌等），说明服务端确实按传入 ID 取数且无归属校验；`examCard/userId/1000` 则渲染出对应考生准考证。
- **待复核点**：原文在 findsomething 后仅称「有一处未授权」，未明确对应到准考证接口；截图中的 examCard 请求仍带 `PHPSESSID` Cookie，也未给出删除 Cookie 的对照请求，故「无需登录即可访问」需在实站上复测确认。

## 触发条件

- 系统用顺序数字 userId 标识用户，且该 ID 出现在查看/打印类页面的 URL 路径或查询参数中。
- 打印/导出/PDF 页面由服务端按 userId 重查数据库并渲染完整字段，未复用列表页的权限过滤，也没有对象归属校验。
- 存在未在前端导航中登记、但 JS/路由里残留的同类接口（如准考证、成绩单），可被 findsomething 一类工具发现。

## 利用步骤

1. 登录普通账号，进入「简历信息」页，点击「打印」，抓包得到形如 `GET /Home/Job/showResume/userId/3801` 的请求。
2. 把路径中的 userId 改成其他数字（如 `1000`），响应即渲染出他人的「公开招聘人员报名表」，含姓名、身份证号、学历、政治面貌等。
3. 对站点跑 findsomething/路由提取，从「IncompletePath」类结果中得到未登记的 `/Home/Job/examCard/userId/`、`/Home/Job/showResume/userId/` 等路径。
4. 直接访问 `/Home/Job/examCard/userId/1000`，得到对应考生的准考证页（姓名、身份证号等）；将 userId 放入 Intruder 可批量遍历（原文仅验证单点）。
5. 用页面的「打印 / 另存为 PDF」导出留证。

## PoC

改写自己简历页 URL 中的 userId，读取他人报名表：

```http
GET /Home/Job/showResume/userId/1000 HTTP/1.1
Host: target
Cookie: PHPSESSID=<自己的有效会话>
```

```http
GET /Home/Job/examCard/userId/1000 HTTP/1.1
Host: target
Cookie: PHPSESSID=<自己的有效会话>
```

前者返回他人的「公开招聘人员报名表」（姓名、身份证号、学历等），后者返回对应考生的准考证。原文称存在一处未授权（疑指 examCard），复测时可去掉 Cookie 对照验证。

## 变体与关联

- 同一站点内 `showResume` 与 `examCard` 是同一模式的两个入口，修一个漏一个即等于没修；`/Home/Job/index` 等未完成路径也值得逐个试跑。
- 与本文档另一张 SQL 注入卡的关系：同一个 `userId` 参数既没有归属校验，也没有参数化，越权和注入往往并存；注入可用于一次性拉取全表而非逐个枚举。
- 与库内其他 IDOR-PII 卡的区别：那些是各自产品/接口的独立场景（xsid 顺序号查询、动态表单字段 ID 越权、移动端 person/permission 接口等），本卡是招聘平台「打印页按 userId 出证」这一特定入口。

## 检测与防御

- 在服务端为每个对象访问做归属校验：当前会话用户 ID 必须等于目标 userId（或角色具备显式授权），不要只依赖前端隐藏入口。
- 打印 / 导出 / PDF 生成接口必须复用与列表页同一套授权中间件，禁止「按 ID 重查」分支绕过权限。
- 用不可枚举的随机标识替代自增 ID 只能提高枚举成本，不能替代授权校验。
- 日志与网关对同一会话短时间连续请求不同 userId 的打印页做告警；对未登记路由做统一鉴权（默认拒绝）。
- 敏感字段按需脱敏（身份证号只展示必要位），并对打印/导出内容做同样处理。
