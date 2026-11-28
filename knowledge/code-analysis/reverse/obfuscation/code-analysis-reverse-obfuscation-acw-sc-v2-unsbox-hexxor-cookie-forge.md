---
id: code-analysis-reverse-obfuscation-acw-sc-v2-unsbox-hexxor-cookie-forge
title: 阿里云盾 acw_sc__v2 反爬 cookie 复算：移位字符串数组 + RC4 缓存明文 + unsbox/hexXor 算法 Python 复现
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: acw-sc-v2-unsbox-hexxor-cookie-forge
aliases:
- acw_sc__v2
- acw_sc_v2 cookie
- 阿里云盾反爬
- 阿里云 WAF JS 挑战
- unsbox hexXor
- 反爬 cookie 离线复算
tags:
- js-reverse
- obfuscation
- anti-bot
- cookie
- rc4
- string-array
- aliyun
- deobfuscation
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V761
  verified_at: '2026-11-14T14:07:48+08:00'
  notes: 已对照原文与全部19张截图核对：02图 Tengine/acw_tc/arg1 挑战页、03-04图 watch Array(56) 与 347 次位移及还原数组、06图 unsbox 置换表与 hexXor 密钥 3000176... 一致、07图 _0x55f3['data'] RC4 缓存明文、08图 Python 复算输出；卡内对原文「348次」与代码 347 次的差异已如实注明。未验证点：arg1 一次性使用及携带 cookie 重放取数效果原文无直接响应截图，未实测。
---

## 一句话结论

目标站点以 `var arg1='<40 位十六进制>'` 开头的混淆 JS 挑战页代替真实响应时，逆向其"字符串数组移位还原 → RC4 逐项解密并缓存 → unsbox 置换 + hexXor 异或"三步后，可在 Python 里离线复算 `acw_sc__v2 = hexXor(unsbox(arg1))`（置换表与 40 位异或密钥固定），带上该 cookie 重放请求即可稳定拿到业务数据。

## 原理

- **挑战机制**：阿里云盾/云 WAF 的无状态 JS 挑战。直接请求时 `Server: Tengine` 返回 200，但响应体是一段混淆脚本，并下发 `Set-Cookie: acw_tc=...`；脚本在浏览器里用服务端下发的 `arg1` 现场算出 `acw_sc__v2` 写入 Cookie 后 `document.location.reload()`，服务端校验该 cookie 后才返回真实内容。arg1 每次请求下发、一次性使用，算法本身不含环境指纹，所以任何客户端都能按同一公式预生成 cookie。
- **混淆层一（数组移位）**：大字符串数组 `_0x4818`（本例 56 项）先被一个 IIFE 做"头出尾进"旋转——`push(shift())` 把首元素移到尾，次数由 IIFE 第二个实参控制（本例按代码为 347 次，原文表述 348 次，off-by-one 不影响结论）。因为加载即重排，静态读到的数组字面量顺序是错的；必须在 IIFE 执行后取运行时数组，或按同一循环逻辑重放移位。原文用 Chrome DevTools 断在访问器调用处（`_0x52d57c(_0x4db1c, _0x1742fd)`）直接读 `_0x4c97f0` 得到还原后数组。
- **混淆层二（RC4 字符串解密 + 缓存）**：访问器 `_0x55f3(index, key)` 用十六进制索引取数组元素，未命中缓存时以该调用点自带的字符串 key 做 RC4 解密，并把明文写回 `_0x55f3['data'][index]`。因此不必手写 RC4：脚本运行到生成 cookie 前，所有用到的字符串都已解密缓存在 `_0x55f3['data']` 对象里，断点后直接读该对象即得明文（`unsbox`、`hexXor`、`prototype`、`console`、`addEventListener`、`DOMContentLoaded` 以及异或密钥 `3000176000856006061501533003690027800375` 等）。
- **算法本体**：`arg1` 为 40 个 hex 字符。`unsbox` 用固定 40 项置换表 P（`[15,35,29,24,33,16,1,38,10,9,19,31,40,27,22,23,25,13,6,11,39,18,20,8,14,21,32,26,2,30,7,4,17,5,3,28,34,37,12,36]`）做逆置换：输入第 i 位字符放到 out[j]，其中 j 满足 P[j]==i+1。`hexXor` 把 unsbox 结果与固定密钥 `3000176000856006061501533003690027800375` 每 2 个 hex 字符（1 字节）异或，输出 40 位 hex。最终 `document.cookie = "acw_sc__v2=" + arg2`，`max-age=3600; path=/`。
- **为什么能离线复刻**：cookie 只由服务端下发的 arg1 经两个确定性函数得到，函数参数（置换表、XOR 密钥）全部硬编码在脚本里，无时间戳、随机数或浏览器指纹参与；服务端验证时执行同一公式，故离线计算结果与浏览器一致。
- **附带的反分析细节**：脚本把 `window.console` 的 log/error/warn/info 替换为 no-op，并以 `while (window['_phantom'] || window['__phantomas']) {}` 检测 PhantomJS 类无头环境，命中会死循环；用真实 Chrome/DevTools 调试则不受影响。

## 触发条件

- 目标接入阿里云盾/云 WAF 的 acw_sc__v2 JS 挑战：直接请求页面或接口返回的正文是含 `var arg1='...'` 的混淆脚本（常见 `Server: Tengine`、同时下发 `acw_tc`），而不是业务数据。
- 能取到响应体中的 arg1，且服务端未把 cookie 与 IP/UA/浏览器指纹强绑定（本挑战仅凭 arg1 计算，绑定较弱）。
- 仅用于授权测试或合规数据采集，注意频率与 robots/服务条款。

## 利用步骤

1. 用 requests 请求目标，判断是否为挑战页：正文搜索 `var arg1=`、`acw_sc__v2`、`_0x` 字符串数组等特征，并保存响应中的 `acw_tc` cookie。
2. 正则提取 arg1：`var arg1='([0-9A-Fa-f]{40})'`。
3. 逆混淆（可用 DevTools，不必手写 RC4）：
   1. 在旋转 IIFE 结束后的访问器调用处下断点，读 `_0x4c97f0` 拿到移位后的数组；
   2. 在 cookie 生成行（`arg2 = ...unsbox...hexXor...`）下断点，读 `_0x55f3['data']`，获得全部已解密字符串，确认 unsbox 置换表与 hexXor 密钥；
   3. 顺带确认最终写入的 cookie 名与格式（`acw_sc__v2=<arg2>`）。
4. 在 Python 中复刻两个函数（见 PoC），以 arg1 计算 acw_sc__v2。
5. 携带 `acw_sc__v2`（连同挑战响应下发的 `acw_tc`）重放请求，确认返回真实内容；arg1 过期后重新请求挑战页取新 arg1 重算。

## PoC

```python
import re
import requests

# unsbox 的固定 40 项置换表（P 的逆置换：输入第 i 位字符放到 out[j]，P[j] == i+1）
PERM = [15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23,
        25, 13, 6, 11, 39, 18, 20, 8, 14, 21, 32, 26, 2, 30, 7, 4,
        17, 5, 3, 28, 34, 37, 12, 36]
XOR_KEY = "3000176000856006061501533003690027800375"


def unsbox(s: str) -> str:
    out = [""] * len(PERM)
    for i, ch in enumerate(s):
        for j, v in enumerate(PERM):
            if v == i + 1:
                out[j] = ch
                break
    return "".join(out)


def hex_xor(s: str, key: str = XOR_KEY) -> str:
    res = []
    for i in range(0, min(len(s), len(key)), 2):
        res.append("%02x" % (int(s[i:i + 2], 16) ^ int(key[i:i + 2], 16)))
    return "".join(res)


def acw_sc_v2(arg1: str) -> str:
    return hex_xor(unsbox(arg1))


def fetch_with_challenge(url: str) -> requests.Response:
    s = requests.Session()
    r = s.get(url)
    m = re.search(r"var arg1='([0-9A-Fa-f]{40})'", r.text)
    if not m:
        return r  # 未命中挑战，直接返回
    cookie = acw_sc_v2(m.group(1))
    return s.get(url, cookies={"acw_sc__v2": cookie})


if __name__ == "__main__":
    resp = fetch_with_challenge("https://target.example/list")
    print(resp.status_code, len(resp.text))
```

```text
# 算法等价形式（去混淆后的伪代码）
acw_sc__v2 = arg1.unsbox().hexXor("3000176000856006061501533003690027800375")
```

## 变体与关联

- 变体（不逆算法）：直接用 Playwright/Selenium 打开挑战页，等脚本自行写 cookie 并 reload 后导出 Cookie 交给 Python，省去复刻，代价是慢且重。
- 变体：若算法升级（换置换表/换 XOR 密钥/arg1 长度变化/加入环境量），以实际样本为准重新走一遍"移位数组 → 缓存明文 → 复刻"流程；本卡公式仅对应 40 字符 arg1 版本。
- 关联：字符串数组移位/取运行时数组的通用思路见 [[code-analysis-reverse-obfuscation-javascript-obfuscator-v530-string-array-extraction]]；RC4 字符串数组 + switch 还原见 [[code-analysis-reverse-obfuscation-jsjiami-v6-string-array-switch-order-extraction]]；DevTools 断点直读运行时数据见 [[code-analysis-reverse-obfuscation-devtools-scope-edit-plaintext-before-encrypt]]；其他反爬挑战（瑞数 cookie_t 扣代码补环境）见 [[code-analysis-reverse-obfuscation-rs-cookie-t-environment-emulation]]。
- 边界：acw_tc 一般也要随请求带回；cookie 有效期约 1 小时（`max-age=3600`），批量任务需处理过期重建；服务端若后续叠加行为风控，单靠复算 cookie 不足以长期绕过。

## 检测与防御

- 防守方：不要把 JS 挑战当唯一防线，叠加 IP/UA/指纹一致性、行为序列与频控、账号风险评分；arg1 一次性化并与 acw_tc/IP 强绑定、缩短有效期，提高离线复算与重放成本；敏感数据接口保持鉴权与限速。
- 检测特征：同一来源大量请求挑战页后立即以复算 cookie 高频访问列表/接口、无静态资源加载的请求序列、cookie 值完全可由 arg1 复现（无环境噪声）。
- 分析方：仅在授权范围操作，控制请求频率，避免触发风控或对目标造成负担。
