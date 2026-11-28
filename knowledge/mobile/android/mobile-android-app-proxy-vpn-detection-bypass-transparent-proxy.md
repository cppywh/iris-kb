---
id: mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy
title: Android APP 代理/VPN 检测对抗：Proxy.NO_PROXY 用 VPN 模式代理，tun0/ppp0 检测用 iptables 透明转发
type: scenario
domain: mobile
path: mobile/android
technique: android-app-proxy-vpn-detection-bypass-iptables-transparent
aliases:
- APP 代理检测对抗
- Proxy.NO_PROXY 绕过
- tun0 ppp0 VPN 检测
- ProxyDroid 抓包
- Postern 抓包
- Burp invisible 透明代理
- iptables DNAT 80 443
tags:
- android
- proxy
- vpn
- detection-bypass
- iptables
- proxydroid
- postern
- burp
- transparent-proxy
- mitm
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V821
  verified_at: '2026-11-15T15:54:13+08:00'
  notes: 已对照全文与全部15张图核对：系统代理失败（图01/02）、Postern VPN钥匙图标与抓包成功（图03/04）、ProxyDroid 192.168.50.177:8888+root后绕过tun0/ppp0检测（图05/06）、iptables -t nat OUTPUT DNAT 80/443（图07）、Burp 80/443双监听All interfaces+invisible+Redirect/Force TLS（图08-11）、443占用netstat/taskkill（图12-14）、ProxyDroid内置REDIRECT 8123/8124规则（图15）均与原文一致；代码片段Proxy.NO_PROXY与NetworkInterface tun0/ppp0检测逐字对应。dedup top候选为SagerNet规则代理/算法助手LSPosed隐藏/Windows热点Netch等不同方案，判新增成立；dup-scan未涉及。原文未给Android/Burp版本，未设affected_versions。未复现实验。
---

## 一句话结论

APP 若用 `Proxy.NO_PROXY` 让请求直连、或枚举 `tun0`/`ppp0` 网络接口判定 VPN 后退出，单纯设置系统代理一定抓不到包；按其检测所在层在下层转发即可：VPN 模式代理（Postern）绕过系统代理检测，iptables 内核转发（ProxyDroid 或手动 DNAT）不产生 tun/ppp 接口又绕过 VPN 检测，再配合 Burp 的 invisible 透明代理监听 80/443 完整抓包。

## 原理

- **检测层次决定绕过位置**：系统代理是应用层设置，`url.openConnection(Proxy.NO_PROXY)` 会创建 `Type.DIRECT` 的连接，应用只走直连，系统代理对其无效，表现为点击请求后卡死、Burp 无包。
- **VPN 模式在 HTTP 之下**：Postern 等基于 `VPNService` 的代理在系统层接管 IP 流量（VPN 协议多工作在二、三层之间，低于 HTTP 所在的应用层），应用即使声明 NO_PROXY，流量仍会进入 VPN 隧道，因此可被抓到。
- **VPN 检测的原理**：VPN 隧道会创建 `tun0`/`ppp0` 等网络接口，应用遍历 `NetworkInterface.getNetworkInterfaces()`，发现特征接口名就直接 `stop()` 退出（表现为闪退）。这类检测只认接口名，不感知内核层转发。
- **iptables 转发不建接口**：ProxyDroid 用 Android/Linux 内核的 Netfilter/iptables 在用户态配置 NAT 规则，把 TCP 流量 REDIRECT/DNAT 到代理端口，整个转发发生在内核网络栈，不创建 tun/ppp 接口，应用看不到 VPN 特征。
- **透明代理与 invisible 模式**：把设备 80/443 出站 TCP 用 `iptables -t nat OUTPUT -j DNAT` 改到 Burp 监听地址后，客户端并不知道自己在跟代理说话，仍按普通 HTTP 发送请求；Burp 必须勾选 `Support invisible proxying` 才能接受这种非代理协议的直接请求，并在 Request handling 中按端口设置 Redirect/Force use of TLS。
- **端口对应关系**：透明转发按目的端口区分明文/加密，80 与 443 必须分别监听（把两个目的端口都 DNAT 到同一个 Burp 监听端口会因协议/端口不匹配出现连接错误）；443 监听若被本机其他服务占用（netstat 可见 LISTENING），需要结束占用进程后重启监听。
- **边界**：iptables/ProxyDroid 需要 root；应用若还做证书固定、mTLS、QUIC（UDP 443）或 native 层网络栈检测，需要叠加证书绕过与阻断 QUIC 等措施。

## 触发条件

- Android 设备已 root（ProxyDroid 或手动 iptables 需要写 NAT 表）。
- 目标 APP 使用 `Proxy.NO_PROXY`、系统代理探测或 `tun0`/`ppp0` 接口名检测来阻止抓包。
- Burp（或 Charles）与设备网络可达，HTTP 场景可直接抓明文；HTTPS 需已安装并信任代理 CA，且目标未启用不可绕过的证书固定。
- 设备与 Burp 监听地址之间无防火墙阻断，80/443 端口未被占用。

## 利用步骤

1. 复现系统代理检测：设备 Wi-Fi 设置手动代理指向 Burp（如 `192.168.50.177:8888`），打开 APP 点击发送请求；若请求卡住且 Burp 无记录，说明应用使用了 `Proxy.NO_PROXY` 等直连逻辑。
2. 绕过系统代理检测：安装 Postern，配置代理服务器指向 Burp 并开启 VPN；状态栏出现钥匙标志后重试，请求应出现在 Burp 中（VPN 位于 HTTP 下层）。
3. 绕过 VPN 接口检测：若 APP 检测到 `tun0`/`ppp0` 后闪退，改用 ProxyDroid（基于 iptables）：填写 Burp Host/Port，授予 root，打开 Proxy Switch；ProxyDroid 不创建 tun/ppp 接口，应用侧接口列表正常，Burp 可继续抓到请求。
4. 设备侧透明代理（可选）：`adb shell` 进入 root shell，添加 NAT 规则把 80/443 出站流量 DNAT 到 Burp 的 80/443；用 `iptables -t nat -L` 确认规则生效。
5. Burp 端配置：Proxy → Options 添加两个监听器，端口分别 80 与 443，Binding 选 `All interfaces`；Request handling 中 80 监听 Redirect to port 80，443 监听 Redirect to port 443 并勾选 `Force use of TLS`；两个监听都勾选 `Support invisible proxying`。
6. 端口冲突处理：若 443 监听启动失败，`netstat -ano | findstr 443` 找到占用 PID，`taskkill /F /pid <pid>` 结束后重试。
7. 验证：APP 请求出现在 Burp 的 HTTP history 中；ProxyDroid 运行时查看 `iptables -t nat -L` 可看到其内置 REDIRECT 规则（http→8123、https 与 5228→8124），说明其内部同样是 iptables 透明转发。

## PoC

```java
// 应用侧检测示例一：直连，系统代理不生效
connection = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);

// 应用侧检测示例二：发现 tun0/ppp0 即退出
Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
while (ifs.hasMoreElements()) {
    String name = ifs.nextElement().getName();
    if (name.equals("tun0") || name.equals("ppp0")) { stop(); }
}
```

```bash
# 设备侧透明代理（root）
adb shell
su
iptables -t nat -A OUTPUT -p tcp --dport 80  -j DNAT --to 192.168.50.177:80
iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to 192.168.50.177:443
iptables -t nat -L

# 443 被占用时
netstat -ano | findstr 443
taskkill /F /pid <PID>
```

```text
# Burp 透明代理监听
Listener 1: port 80,  All interfaces, invisible proxying, Request handling -> Redirect to port 80
Listener 2: port 443, All interfaces, invisible proxying, Request handling -> Redirect to port 443, Force use of TLS
注意：80/443 需各自独立监听器，不能把两个端口转发到同一个监听端口
```

- 实测：系统代理下 APP 无请求；改用 Postern（VPN 模式）后 Burp 抓到请求；开启 ProxyDroid 后即使应用做 `tun0`/`ppp0` 检测也能抓到；iptables DNAT + Burp invisible 同样成功。

## 变体与关联

- 变体：VPN 模式代理可用 Postern、SagerNet、Clash 等任何基于 `VPNService` 的客户端；设备侧转发可用 ProxyDroid、手动 iptables，或 Windows 热点 + TUN 网卡等免 root 方案。
- 关联：[[mobile-android-sagernet-rule-proxy-avoid-system-proxy-detection]]（VPN 模式规则代理规避系统代理检测）；[[mobile-android-windows-hotspot-netch-tun-reqable-transparent-proxy]]（Windows 热点 + Netch TUN 的免 root 透明代理）；[[mobile-android-anti-detection-root-emulator-proxy]]（iptables DNAT + 阻断 QUIC 的反检测全套）。
- 关联：HTTPS 场景需先解决证书信任与 pinning：[[mobile-android-ssl-pinning-bypass-cert-frida]]。
- 边界：ProxyDroid/iptables 需 root；未阻断 UDP 443（QUIC）时部分流量可能绕开 TCP 转发；Burp invisible 只处理 80/443，非标准端口需另加规则与监听。

## 检测与防御

- 检测（应用侧）：同时检查系统代理、`ProxySelector`、网络接口名（tun/ppp/tap）、VPN 状态与 DNS 变化；对代理 CA 做证书固定（pinning）、对敏感接口用 mTLS 与请求签名；优先走 QUIC/HTTP3 或 native 网络栈增加抓包成本。
- 检测（终端/企业侧）：设备不得随意 root；MDM 策略禁止未知 VPN/证书；监控异常代理监听端口与系统证书变更。
- 防御思路：任何单层检测都可被下层转发绕过，安全设计应把信任建立在密码学（pinning/mTLS）而非"是否走了代理"的环境判断上。
- 红队自检：抓包结束清理 iptables 规则（`iptables -t nat -F OUTPUT`）、关闭 VPN/ProxyDroid 并移除代理 CA。
