---
id: web-generic-auth-selenium-browser-automation-login-bruteforce
title: Selenium 浏览器自动化驱动登录爆破：绕过前端 JS 加密并自动识别图形验证码
type: scenario
domain: web
path: web/generic/auth
technique: selenium-browser-automation-login-bruteforce
aliases:
- Selenium 爆破登录
- 浏览器自动化口令爆破
- 绕过前端 JS 加密
- ddddocr 元素截图识别验证码
- selenium 验证码识别爆破
tags:
- web
- auth
- brute-force
- selenium
- browser-automation
- captcha
- ocr
- javascript-encryption
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V804
  verified_at: '2026-11-15T06:03:05+08:00'
  notes: 已对照原文全文与 14 张图片（含 13/14 GIF 抽帧）核对：ddddocr 元素截图识别、Pikachu 无验证码/服务端验证码两套循环、openvpn Access Server admin 登录与 current_url=/admin/status_overview 判据、字典 123456 命中截图均与原文一致；XPath 由 label 层级简化为 //form//label[n]，语义等价。未验证点：原文未实际演示前端 JS 加密目标（仅作为动机描述），卡片按通用手法泛化；frontmatter 无 sources/source_url；本库未复跑 PoC。
---

## 一句话结论

当登录页在提交前用前端 JS 对账号口令做加密、签名或校验，并且带图形验证码，导致 Burp 直接重放或改包造不出合法请求时，可以用 Selenium 驱动真实浏览器完成「输入 → 前端加密 → 提交」，再对验证码 img 元素截图并交给 ddddocr 识别回填，按页面文案或跳转 URL 判断成功，逐条跑口令字典完成登录爆破。

## 原理

- 前端 JS 加密、签名、时间戳与 nonce 都发生在浏览器上下文里：页面加载后由 JS 读取输入框的值、生成随机 key、调用加密库、拼接签名，再交给表单或 XHR 发送。Burp Repeater/Intruder 直接构造的是最终请求，不执行页面 JS，所以改了口令却造不出与之匹配的密文或签名，服务端解密/验签失败，爆破无法进行。
- Selenium 通过 WebDriver 驱动真实浏览器：`send_keys` 把口令键入输入框，`click` 触发表单的提交逻辑，页面自身的加密函数照常执行——攻击者不需要读懂也不需要复刻加密算法，浏览器就是现成的加密预言机。Session Cookie、CSRF token、一次性 nonce 等也由浏览器会话自动维护，天然与请求匹配。
- 图形验证码绑定在登录会话上，登录失败后页面通常刷新新的验证码元素。用 `find_element(...).screenshot(...)` 截取渲染后的验证码图片，ddddocr 离线识别后 `send_keys` 回填，就能在同一个浏览器会话里完成「换验证码 → 识别 → 提交」循环，无需单独重放图片请求，也绕开了验证码与 Cookie 的绑定问题。
- 成功判据可以取 DOM 文本（如页面出现 login success），也可以取 URL 变化（如登录后跳转到 /admin/status_overview）。判据稳定是本方法落地的前提。
- 该手法比请求级爆破慢（每次尝试都要操作页面、等待渲染），但它针对的正是「前端加密 + 验证码」这类让纯抓包爆破失效的目标；其成立根源仍是认证接口缺少服务端速率限制、账号锁定与行为风控，前端加密本身不构成认证强度。

## 触发条件

- 登录请求的账号/口令字段由前端 JS 加密、签名或计算后再提交，直接重放 Burp 抓到的请求无法通过校验；或验证码图片与会话强绑定，无法单独重放图片请求。
- 登录接口没有账号锁定/指数退避，或阈值高于字典规模；没有行为验证码、设备指纹等风控。
- 能访问登录页并稳定定位账号、口令、验证码、提交按钮元素（XPath/CSS/ID）。
- 已知有效用户名（如 admin、openvpn 等默认或常见账号），并准备了口令字典。
- 运行环境有与浏览器大版本匹配的 WebDriver 和可用的 OCR 模型（本例为 ddddocr）。

## 利用步骤

1. 在浏览器打开登录页，确认登录请求在 DevTools 中是以密文字段或签名头提交的；把抓到的请求在 Burp 里改口令重放，验证失败，说明直接重放不可行。
2. 用 DevTools 定位账号输入框、口令输入框、验证码图片、验证码输入框、提交按钮的 XPath/CSS；确认登录失败后验证码是否刷新。
3. 安装 selenium 与 ddddocr，下载与浏览器主版本一致的驱动；用 `webdriver.Chrome` 启动并打开登录页。
4. 写循环：定位元素 → 输入固定用户名与字典口令 → 截取验证码元素 → OCR 识别 → 回填验证码 → 点击提交 → 用页面文案或 `driver.current_url` 判断成功 → 失败则刷新/等待页面进入下一轮。
5. 命中口令后人工登录复核，并继续寻找后台高价值功能（上传、导出、配置修改等）。

## PoC

```python
# pip install selenium ddddocr
from time import sleep
import ddddocr
from selenium import webdriver
from selenium.webdriver.common.by import By

ocr = ddddocr.DdddOcr()
driver = webdriver.Chrome()  # 驱动与浏览器主版本需一致
driver.get("https://target/admin/")

for password in open("pass.txt", encoding="utf-8"):
    password = password.strip()
    if not password:
        continue
    driver.find_element(By.ID, "username").clear()
    driver.find_element(By.ID, "username").send_keys("admin")
    driver.find_element(By.ID, "password").clear()
    driver.find_element(By.ID, "password").send_keys(password)

    captcha_img = driver.find_element(By.XPATH, '//form//label[4]/img')
    captcha_img.screenshot("captcha.png")
    code = ocr.classification(open("captcha.png", "rb").read())

    captcha_box = driver.find_element(By.XPATH, '//form//label[3]/span/input')
    captcha_box.clear()
    captcha_box.send_keys(code)
    driver.find_element(By.XPATH, '//form/div[2]/label/input').click()
    sleep(1)

    if driver.current_url.endswith("/admin/status_overview"):
        print("hit:", password)
        break
    driver.refresh()
```

```text
# 无验证码的目标可去掉 captcha 相关行，直接按页面文案判断：
# 例如读取登录按钮附近提示元素的文本是否为 login success
```

## 变体与关联

- 变体：Playwright、Puppeteer、DrissionPage 等浏览器自动化库；也可用 `page.evaluate` 调用页面加密函数取密文，再用 requests 高速重放，兼顾浏览器执行环境与请求级速度。
- 变体：JS RPC 把页面加密/签名函数暴露给 Burp 或 mitmproxy 自动加密加签，见 [[web-generic-auth-jsrpc-mitmproxy-signature-header-injection]]；读懂算法后在本地复刻加密的请求级方案见 [[web-generic-auth-hybrid-rsa-aes-login-bruteforce]]。
- 关联：[[web-generic-auth-captcha-ocr-username-enum-bruteforce]]（ddddocr + Burp captcha-killer 的请求级验证码爆破）、[[web-generic-auth-login-bruteforce-response-payload]]（爆破响应判读）、[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]（验证码仅前端校验）。
- 边界：账号锁定、IP/设备限速、行为验证码、MFA 会让浏览器自动化同样失效；WebDriver 特征（navigator.webdriver、CDP、机械化鼠标轨迹）可被风控识别。

## 检测与防御

- 防御：服务端按账号 + IP + 设备指纹限速并做失败计数、指数退避与临时锁定；图形验证码之外叠加行为验证（滑块/点选/风险评分）与 MFA，不只依赖字符 OCR 难度。
- 防御：识别自动化浏览器特征（navigator.webdriver、CDP 调试端口、WebGL/UA 指纹异常）与机械化输入节奏；对同一会话高频「刷新验证码—登录失败」序列告警。
- 检测：同一来源固定间隔的登录提交、单账号多口令尝试、验证码刷新与登录失败次数的比例异常、成功前大量 no such element/页面等待行为（服务端侧体现为高频登录失败）。
- 认识边界：前端加密与签名不是认证强度，浏览器能做的事自动化工具也能做；真正有效的是服务端风控与强口令策略。
