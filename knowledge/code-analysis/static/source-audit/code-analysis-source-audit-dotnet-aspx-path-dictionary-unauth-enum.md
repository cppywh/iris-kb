---
id: code-analysis-source-audit-dotnet-aspx-path-dictionary-unauth-enum
title: .NET 源码已知时批量定位未授权页面：dir 导出全量 aspx 路径做字典，按响应长度区分可访问与空响应
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: dotnet-aspx-path-dictionary-unauth-enumeration
aliases:
- aspx 路径字典
- 未授权页面枚举
- 源码页面清单跑未授权
- dir /s /b *.aspx
- 响应长度判断未授权
tags:
- dotnet
- aspnet
- source-audit
- audit
- unauth
- directory-bruteforce
- burp
- webforms
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V829
  verified_at: '2026-11-15T21:07:39+08:00'
  notes: 已对照原文《记一次项目中如何快速定位.net漏洞点》全文与9张截图核对：dir /a /s /b *.aspx 导出路径、Burp 按响应长度区分（大响应 50615/31981/23991 为可访问，197 字节空响应为登录/需参）与图5/6一致；Inherits→ILSpy 反编译、保存代码、findstr /msi /c:saveas 结果与图3/4/7/8/9一致。原文未声明版本，未设 affected_versions。dedup 最高候选 dotnet-mvc-ilspy-route-search（路由还原/sink搜索）与本卡（未授权页面枚举）互补非同链，理由成立。未验证点：未复现目标环境枚举。
---

## 一句话结论

拿到 ASP.NET WebForms 源码/发布目录后，用 `dir /a /s /b *.aspx` 导出全部页面物理路径并整理成 URL 字典，交给 Burp Intruder 逐一请求，按响应长度区分：返回 200 且响应体较大的是可直接访问（可能未授权）的页面，约 197 字节的空响应多是登录校验/重定向或需要参数的页面；命中清单再逐个手工验证，能在大量后台页面中快速找到未授权入口。

## 原理

- **源码给出完整路由清单**：WebForms 每个 `.aspx` 对应一个物理路径和 URL（除 UrlRewrite/路由映射外基本一一对应）；从源码目录导出 `*.aspx` 比黑盒目录扫描更全、更准，后台管理页也会一并列出。
- **授权缺口不一定体现在状态码**：很多页面的登录校验写在 Page_Load 或基类里，未登录时仍返回 200，只是输出登录框、空内容或统一错误页；因此不能只看 200/302，需要看响应长度和内容。
- **响应长度是低成本判据**：可访问的业务页面通常有完整 HTML（数千字节以上）；无权限/需登录的页面往往是极短空壳（文中为 197 字节），或统一跳转页。把 200 响应按长度排序，大响应优先验证，能快速缩小范围。
- **为何要专用字典**：通用目录扫描字典命中后台/自定义页面名的概率低，且会带入大量无关请求；用源码页面清单跑，命中率高、噪声小、可解释。
- **页面与代码的联动**：命中页面后回到 aspx 的 `Inherits`/`CodeBehind` 与 bin DLL，可继续审计该页面的参数处理；发现上传/查询等功能点时，再结合 `saveas`/SQL 关键字全局搜索扩大战果。

## 触发条件

- 已获得 ASP.NET 站点源码或发布目录（开源系统、源码泄露、供应商部署包等）。
- 页面数量较多，手工逐个访问成本高；测试获得授权并允许批量请求。
- 站点未对未授权请求统一返回 401/302，页面存在“200 + 空内容/登录壳”的差异。
- 目标存在 UrlRewrite/自定义路由时，物理路径与 URL 的对应关系需先确认（可通过 aspx 的继承类与 Global.asax 路由推断）。

## 利用步骤

1. 在源码根目录导出全部页面路径：
   `dir /a /s /b *.aspx`（Windows），或 `find . -name '*.aspx'`。
2. 把绝对路径裁剪成站点相对 URL（去掉源码根前缀、反斜杠换斜杠），得到以 `/` 开头的路径字典；保留 `Manage`、`Admin` 等后台目录路径。
3. 将字典导入 Burp Intruder，GET 请求目标站点，关闭跟随重定向，线程数按授权测试要求控制。
4. 结果按状态码过滤 200，再按响应长度降序排序；大响应页面优先人工访问验证功能与权限。
5. 对长度很短（如约 197 字节）的页面，查看响应内容判断是登录校验、空壳还是需要传参；需要参数的按 aspx 代码或表单字段补参后再测。
6. 将确认未授权的页面按功能分类（查询/上传/导出/管理操作），再对每类做参数级测试；若发现上传等功能点，回到源码定位对应 `SaveAs`/文件处理代码构造数据包。

## PoC

页面清单导出与 URL 化（示意）：

```text
C:\>dir /a /s /b *.aspx
C:\...\Pay\Weixin\NativePayPage.aspx
C:\...\Manage\Teacher\List.aspx
C:\...\Manage\Sys\SysPara.aspx
C:\...\Utility\CodeImg.aspx
...
```

Burp Intruder 配置要点（非可执行利用代码）：

```text
Payloads: /Pay/Weixin/NativePayPage.aspx
          /Manage/Teacher/List.aspx
          /Manage/Sys/SysPara.aspx
          ...
Attack: Sniper，GET，不跟随重定向
结果过滤：Status=200，按 Length 降序
判读：Length 大（如 50615/31981/23991）= 页面有内容，优先验证未授权
       Length≈197 且 body 为空 = 登录校验/需传参
```

## 变体与关联

- 变体：用 `find / name`、ripgrep `--files` 或 ILSpy/发布目录文件列表生成字典；对 MVC 项目改用 Controller/Action 路由清单。
- 变体：把 aspx 查询串参数（`?id=` 等）从源码中提取一并放入字典，直接覆盖“需要参数才出内容”的页面。
- 关联：[[code-analysis-source-audit-dotnet-mvc-ilspy-route-search]]（aspx Inherits→bin DLL、Global.asax/AreaRegistration 还原路由与 sink 全局搜索，是本卡命中页面后的下一步）；[[code-analysis-source-audit-java-auth-config-unauth-endpoint-enumeration]]（Java 侧从鉴权配置枚举匿名接口，思路相近但入口不同）；[[code-analysis-source-audit-jsp-legacy-oa-include-auth-filter]]（JSP 侧按缺失 include/鉴权代码定位未授权页面）。
- 边界：UrlRewrite、自定义 HttpHandler、Area 路由会使物理路径与 URL 不一致；统一 200 登录壳且长度相近时需改用内容关键字/跳转特征判断。

## 检测与防御

- 服务端对未登录/无权限请求统一返回 401/302，不要返回 200 空壳，避免响应长度差异泄露页面存在性与授权状态。
- 鉴权在基类/全局 Filter 中统一实施，逐页校验开关不可遗漏；后台目录限制来源 IP/二次认证。
- 检测：短时间内大量 aspx 路径枚举、来源集中于源码清单中的后台页面、响应长度分布异常；结合 WAF/访问日志告警并限速。
- 防守方审计：发布包不要携带源码与页面清单，关闭目录浏览；对管理页面做统一鉴权与最小暴露。
