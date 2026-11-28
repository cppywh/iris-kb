---
id: code-analysis-source-audit-dtcms-des-md5-salt-password-decrypt
title: DTcms「加盐哈希」实为 DES 可逆加密：key/IV 取 MD5(salt) 前 8 字符，审计 Decrypt 流程还原库中口令
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: dtcms-des-md5-salt-reversible-password-decrypt
aliases:
- DTcms 密码解密
- DESEncrypt 解密
- MD5(salt) 前 8 位 DES key
- 加盐 MD5 破解不了改审计
- login.aspx.cs GetModel
- manager.cs GetSalt
tags:
- code-analysis
- source-audit
- dotnet
- dtcms
- des
- md5
- salt
- credential-recovery
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:51:21+08:00'
  notes: 已对照全文与9张图核对：login.aspx.cs→BLL.manager.GetModel→GetSalt→DESEncrypt.Encrypt(password,salt)、DESEncrypt中Key=IV=MD5(sKey).Substring(0,8)的ASCII字节、密文大写十六进制、Decrypt逆运算及System.Web.dll依赖均与原文源码一致；3个账号密文经Decrypt输出lina790419/asdfghjk1/sunlue2009（未在卡中保留明文）。修正一处：原文只展示解密得到明文，未验证明文登录，删去「可登录的」措辞。dedup top候选为AES自定义KDF与DES恶意样本配置解密，属不同目标/环境，判新增成立；dup-scan未涉及。未复现解密。
---

## 一句话结论

数据库里的管理员 password 看似加盐 MD5、爆破网站也解不出，但审计 DTcms 源码会发现登录逻辑调用的是 `DESEncrypt.Encrypt(password, salt)`——DES 的 Key 与 IV 都取 `MD5(salt)` 的前 8 个字符，属于对称可逆加密；拿到库中的「密文 + salt」后复用同一 `Decrypt` 方法即可逐条还原明文，无需破解任何哈希。

## 原理

- 直觉上 password 字段是 32 位十六进制、旁边又有 salt 列，很容易被当成「MD5(password+salt)」。但 DTcms 的登录流程是：`login.aspx.cs` → `BLL.manager.GetModel(user, pwd, true)` → 取该用户 salt → `DESEncrypt.Encrypt(pwd, salt)` → 用结果与库中 password 比较。
- `DESEncrypt.Encrypt(Text, sKey)` 的实现是标准 DES：明文按默认编码转字节，`des.Key = des.IV = ASCII(MD5(sKey).Substring(0, 8))`，加密后把密文逐字节格式化为大写十六进制字符串。因此库里的 password 是 DES 密文，salt 是密钥种子；两者都不需要保密，持有它们就能解密。
- `Decrypt(Text, sKey)` 是该过程的逆运算：十六进制转字节 → 同样的 Key/IV 派生 → DES 解密 → 按默认编码转回字符串。把源码里的 Decrypt 原样抄出来即可批量解密，强哈希爆破在这里完全是错方向。
- 这条思路可推广：审计任何「密码字段 + salt 列」的系统时，先确认它是哈希还是可逆加密——搜索 `Encrypt`/`Decrypt`/`DES`/`AES`/`CryptoServiceProvider`，若存在对应的解密函数且 key 可由 salt/固定常量派生，就属于可逆存储。

## 触发条件

- 已通过 SQL 注入、备份泄露、数据库文件读取等方式拿到管理员的 password 密文与 salt。
- 能获取目标 CMS 源码（开源仓库、安装包、源码泄露、反编译 bin），且确认密码处理为可逆加密而非慢哈希。
- 能运行 .NET 代码（引用 System.Web.dll），或用其他语言复刻 MD5 + DES 派生逻辑。
- 目标未对 salt 做二次保密（salt 与密文同表存储）。

## 利用步骤

1. 在 `DTcms.Web` 中找到登录页后台代码 `login.aspx.cs`，确认校验入口 `BLL.manager.GetModel(userName, userPwd, true)`。
2. 在 `DTcms.BLL/manager.cs` 中找到 `GetModel(string user_name, string password, bool is_encrypt)`：`salt = dal.GetSalt(user_name)` 后 `password = DESEncrypt.Encrypt(password, salt)`，即登录时对输入做可逆加密后比对。
3. 在 `DTcms.Common/DESEncrypt.cs` 中确认 Key/IV 均为 `MD5(sKey).Substring(0,8)` 的 ASCII 字节，加密输出为十六进制字符串。
4. 抄写 `Decrypt(Text, sKey)` 到本地控制台程序，`using System.Web` 并引用 `System.Web.dll`（`FormsAuthentication.HashPasswordForStoringInConfigFile` 需要）。
5. 把抓到的「password 密文 / salt」逐条传入 `Decrypt`，得到明文；用明文登录后台验证。

## PoC

```csharp
using System;
using System.Security.Cryptography;
using System.Text;
using System.Web;

static string Decrypt(string Text, string sKey)
{
    DESCryptoServiceProvider des = new DESCryptoServiceProvider();
    int len = Text.Length / 2;
    byte[] inputByteArray = new byte[len];
    for (int x = 0; x < len; x++)
        inputByteArray[x] = Convert.ToByte(Text.Substring(x * 2, 2), 16);
    string k = FormsAuthentication.HashPasswordForStoringInConfigFile(sKey, "md5").Substring(0, 8);
    des.Key = ASCIIEncoding.ASCII.GetBytes(k);
    des.IV  = ASCIIEncoding.ASCII.GetBytes(k);
    var ms = new System.IO.MemoryStream();
    var cs = new CryptoStream(ms, des.CreateDecryptor(), CryptoStreamMode.Write);
    cs.Write(inputByteArray, 0, inputByteArray.Length);
    cs.FlushFinalBlock();
    return Encoding.Default.GetString(ms.ToArray());
}

// 用法：Decrypt("<库中 password 密文>", "<该行 salt>")
```

- 实测对多条「密文 + salt」调用 Decrypt 均成功输出明文口令（原文以 3 个账号验证），说明该字段确为可逆 DES 而非加盐哈希。
- 复刻要点：Key 与 IV 相同；取 MD5 十六进制字符串的前 8 个字符（不是字节）；密文按两位一组转字节。

## 变体与关联

- 若确认是真正的加盐慢哈希（bcrypt/PBKDF2/Argon2），只能走字典/规则爆破，本方法不适用。
- 关联：[[web-generic-sqli-dtcms-stacked-insert-admin-installer-hash-upload-getshell]] 是本场景的前置链——通过堆叠注入拿到管理员表数据或直接插入账号；本卡解决「拿到数据后如何还原口令」。
- 同类可逆存储思路见 [[crypto-aes-custom-kdf-md5-salt-iv-sha256-iter-db-decrypt]]（自定义 KDF 的数据库字段解密）。
- 变体：其他 .NET CMS 常见固定 key 的 DES/AES、`MD5(salt)` 派生 key 的写法，审计时按 `Encrypt`/`Decrypt` 关键字全局搜索。
- 边界：源码经过混淆/定制、salt 被额外加密、或使用了带随机 IV 且 IV 不落库的方案时，本方法需要额外逆向。

## 检测与防御

- 检测（攻防演练蓝队视角）：数据库中出现「password 十六进制 + salt」同表且可被离线解密的组合；Web 进程日志出现异常大批量读取管理员表的查询。
- 防御：口令必须使用带随机盐的慢哈希（bcrypt、PBKDF2、Argon2）存储，禁止使用 DES/AES 等可逆加密或固定 key；源码与安装包不得包含可直接登录的默认口令哈希对；数据库账号最小权限，限制管理员表读取；泄露后立即重置口令并审计登录。
