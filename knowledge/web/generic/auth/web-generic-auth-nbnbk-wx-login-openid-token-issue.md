---
id: web-generic-auth-nbnbk-wx-login-openid-token-issue
title: nbnbk 商城 wx_login 只信 openid 直接签发 access_token：无微信 code/签名校验，任意 openid 登录或创建账号并拿到 API 令牌
type: scenario
domain: web
path: web/generic/auth
technique: nbnbk-wx-login-openid-unauth-token-issue
aliases:
- wx_login 任意登录
- openid 签发 token
- 微信登录未校验 code
- 商城 CMS token 获取
tags:
- php
- thinkphp
- cms
- auth-bypass
- wechat-login
- openid
- token
- unauth
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V840
  verified_at: '2026-11-16T02:07:01+08:00'
  notes: 已对照原文与32张图核对：Login.php wx_login→UserLogic::wxLogin（图12/13/14）只按 openid 查/建用户并 getToken（图07/09/10 源码），checkToken 仅查库（图11）；图15/16 提交 openid=1 即返回 token 87b5fd...，无需微信 code/签名，链成立。核对时修正响应示例：用户 id 为 10，token 表记录 id 为 15，原卡把两者混写。未验证点：未本地复现；frontmatter 无 sources/source_url。
---

## 一句话结论

nbnbk 商城（ThinkPHP 5.0.24）的 `POST /api/login/wx_login` 只接收 `openid/unionid/nickname` 等字段，`UserLogic::wxLogin()` 直接按 `openid` 查用户、不存在则创建，随后调用 `getToken()` 签发 `access_token` 并在响应中返回；整个流程没有微信 `code` 换取 openid 的服务端校验、没有签名/票据验证，攻击者提交任意 `openid` 即可登录为已有用户或新建用户，获得所有需要 `access_token` 的 API 的访问权（文章用它进一步调用文件上传接口 getshell）。

## 原理

- **入口**：`application/api/controller/Login.php` 的 `wx_login()` 执行 `$this->getLogic()->wxLogin(request()->param())`，参数全部来自请求表单，无中间件鉴权。
- **openid 即身份**：`application/common/logic/UserLogic.php` 的 `wxLogin($data)`：
  - `$user = $this->getModel()->getOne(['openid' => $data['openid']]);` 直接以请求里的 openid 查用户；
  - `if (!$user) { ... }` 不存在时按请求字段创建新用户；
  - 更新 `login_time`，取 `user_info`，执行 `$token = logic('Token')->getToken($user_info['id'], Token::TOKEN_TYPE_WEIXIN);` 并把 `token` 放进返回数据。
- **token 机制**：`TokenLogic::getToken($user_id,$type)` 生成 `md5($type.'-'.$user_id.'-'.microtime().rand(0,9999))`，插入 token 表（循环避免重复）；`checkToken($access_token)` 只做数据库查询与 `expire_time` 判断。token 不可离线伪造，但可由本接口合法签发。
- **为什么是漏洞**：微信登录的正确流程需要客户端把微信返回的临时 `code` 交给服务端，服务端用 appid/secret 调微信接口换取 openid，并校验签名/来源；这里把 openid 当成用户可控输入，等于跳过第三方身份验证，任意人可声明自己是任意 openid。
- **危害**：获得合法 access_token 后可调用所有受 token 保护的接口；文章用它请求 `download_img`，把远程 PHP 文件写到 Web 目录 getshell（见关联卡）。如果已有用户的 openid 可枚举/泄露，还可直接冒用其身份。

## 触发条件

- 目标为 nbnbk 商城（ThinkPHP 5.0.24），`/api/login/wx_login` 可访问且微信登录功能开启；
- 用户表按 openid 关联，且接口未校验微信 code/签名（原版默认）；
- 攻击者知道或猜到一个 openid（可任意新建，文章用 `openid=1`）。

## 利用步骤

1. 直接 POST `openid=1&unionid=1&sex=1&head_img=1&nickname=1` 到 `/api/login/wx_login`。
2. 响应 `{"code":0,"msg":"登录成功","data":{...,"token":"<32位>",...}}`，取出 token。
3. 携带该 token 调用需要鉴权的 API（如上传/下载接口），或在后续请求中作为 `access_token` 参数使用。
4. 若目标已有用户 openid 泄露，可替换为对应用户的 openid 冒充登录。

## PoC

```http
POST /api/login/wx_login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 46
Connection: close

openid=1&unionid=1&sex=1&head_img=1&nickname=1
```

响应示例（文章截图）：`{"code":0,"msg":"登录成功","data":{"id":10,...}}`，其中签发的 token 记录为 `{"id":15,"token":"87b5fd1230df78dad5a62924426a9a6d","type":2,"user_id":10,...}`（token 表记录 id 与用户 id 是不同字段）。

## 变体与关联

- **token 受保护接口利用**：`download_img` 的 SSRF+任意文件写入（[[web-php-rce-nbnbk-download-img-curl-fopen-webshell]]）即用本接口取得的 token 打通；同站 `getFileBinary`/`curl_upload_image` 的 SSRF 未鉴权（见 [[web-generic-ssrf-nbnbk-getfilebinary-curl-upload]]）。
- **通用模式**：第三方登录（微信/QQ/支付宝）接口只接收 openid/userid 而不校验 code 或签名，是常见的认证绕过；审计时看服务端是否真正调用第三方 API 验证。

## 检测与防御

- 微信登录必须由服务端用 `code` + appid/secret 调微信 `jscode2session` 换取 openid，并校验返回的 session_key/签名；绝不接受客户端直接提交 openid 作为身份。
- 登录接口做来源校验、频率限制与异常 openid 监控；token 绑定设备/UA/IP 并设置短有效期与刷新机制。
- 对新建用户流程增加风控（同一 IP 大量注册、异常昵称），日志记录 openid 来源。
