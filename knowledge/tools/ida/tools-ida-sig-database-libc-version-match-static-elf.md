---
id: tools-ida-sig-database-libc-version-match-static-elf
title: 静态链接 stripped ELF 的 libc 符号恢复：GCC 串锁定 libc 版本，加载 sig-database 同名 FLIRT 签名后从 __libc_start_main 定位 main
type: scenario
domain: tools
path: tools/ida
technique: ida-flirt-prebuilt-libc-signature-by-gcc-version
aliases:
- push0ebp/sig-database
- sig-database libc 签名
- libc6 FLIRT 签名
- 静态链接 libc 符号恢复
- GCC 版本识别 libc
- __libc_start_main 定位 main
tags:
- ida
- flirt
- sig-database
- libc
- static-linking
- symbol-recovery
- reverse
- linux
- tools
cve: []
severity: info
confidence: medium
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V715
  verified_at: '2026-11-14T01:31:34+08:00'
  notes: '已对照原文与截图核对：GCC 串 41a290 GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0、sig-database 路径 ubuntu/libc6/20.04 (focal)/amd64/libc6_2.31-0ubuntu9.4_amd64.sig、放入 IDA Pro 7.7 sig/pc、File→Load file→FLIRT signature file 均与 img03-06 一致；恢复 memset/read/strcpy 后定位 main 与 img08 反编译一致。未验证点：原文未逐步展示从 __libc_start_main 第一个参数追 main 的过程，属标准方法补充；本机未复验签名加载。'
---

## 一句话结论

对静态链接且被 strip 的 ELF，`strings -tx bin | grep GCC` 能读出编译工具链版本，据此到社区签名库 push0ebp/sig-database 取同版本 libc 的预编译 FLIRT 签名（例如 `libc6_2.31-0ubuntu9.4_amd64.sig`），放进 IDA 的 `sig/pc` 目录后通过 File → Load file → FLIRT signature file 加载；IDA 会把静态链入的 libc 函数从 `sub_xxx` 恢复成 `memset/read/strcpy/__libc_start_main` 等名字，再顺着 `__libc_start_main` 的第一个参数即可定位 `main` 与漏洞函数。

## 原理

- **FLIRT 为什么能识别静态 libc**：FLIRT 用函数起始若干字节的指令模式（忽略重定位与地址常量）与签名库比对。静态链接会把 libc 的目标代码原样复制进最终 ELF，只有地址被重定位，指令选择与函数结构在相同编译器/相同 libc 构建下高度一致，因此模式可以精确命中；命中后 IDA 把 `sub_xxx` 重命名为库函数名并标记为 library function。
- **为什么必须先匹配版本**：不同 libc 补丁版本、不同发行版编译选项、不同编译器版本都会改变指令序列；拿错版本的签名轻则大量匹配不上，重则误匹配把无关函数标成库函数。所以先用 GCC 注释串确定工具链与发行版，再取同名同版本的签名。
- **版本线索怎么读**：`strings -tx pwn | grep GCC` 输出形如 `41a290 GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0`——编译器 9.4.0、发行版 Ubuntu 20.04（focal），对应 libc6 `2.31-0ubuntu9.4`。`-tx` 给的是文件偏移，用于确认字符串存在，不是虚拟地址。
- **签名库的组织方式**：push0ebp/sig-database 按 `发行版/libc6/<发行版代号>/<架构>/libc6_<版本>_<架构>.sig` 存放 IDA 可直接加载的 `.sig`，文件名本身就是版本标识；选与字符串完全一致的版本即可。
- **加载与生效**：x86/x64 的签名放在 IDA 安装目录 `sig/pc/`（也可任意位置手动选择）；通过 File → Load file → FLIRT signature file 选中后，IDA 重新扫描并应用名称。
- **为什么能顺势找到 main**：恢复出 `__libc_start_main` 后，在 `_start`/`__libc_start_main` 调用点可以看到第一个参数就是 `main` 的函数指针（如 `lea rdi, main`），xref/参数跟踪即可落到主函数；本例由此定位到登录循环与两处 `strcpy`，后续栈布局分析才得以展开。

## 触发条件

- 目标为静态链接且 strip 的 ELF，函数显示为 `sub_*`，缺少可读符号；
- 需要恢复 libc 函数语义或定位 `main`/启动流程，逐个逆向成本过高；
- 能从 `.comment`/`.rodata` 的 GCC 串或其它线索确定编译器与 libc 版本；
- sig-database 中存在对应发行版/版本/架构的签名，且 IDA 版本能加载该 `.sig`。

## 利用步骤

1. **确认目标形态**：`file pwn` 看到 `statically linked, stripped`；`checksec` 也常用于确认非 PIE 等属性（本例基址 `0x400000`）。
2. **读工具链版本**：`strings -tx pwn | grep "GCC"`，示例得到 `GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0`。
3. **映射 libc 版本**：Ubuntu 20.04 → focal，libc6 `2.31-0ubuntu9.4`。
4. **取签名**：在 push0ebp/sig-database 仓库按 `ubuntu/libc6/20.04 (focal)/amd64/libc6_2.31-0ubuntu9.4_amd64.sig` 下载。
5. **放入 IDA**：复制到 IDA 安装目录 `sig/pc/`，或在加载时手动指向文件。
6. **加载**：IDA 菜单 File → Load file → FLIRT signature file，选择该 `.sig`；IDA 自动重新分析。
7. **验证与定位 main**：检查 `memset/read/strcpy/__libc_start_main` 等是否已恢复；从 `__libc_start_main` 的调用点跟第一个参数得到 `main`，再进入目标函数分析漏洞（本例为 protobuf 登录循环与 `strcpy` 溢出）。

## PoC

```bash
file pwn                              # statically linked, stripped
strings -tx pwn | grep "GCC"
# 41a290 GCC: (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0
# -> Ubuntu 20.04 focal / libc6 2.31-0ubuntu9.4
# 下载 sig-database: ubuntu/libc6/20.04 (focal)/amd64/libc6_2.31-0ubuntu9.4_amd64.sig
cp libc6_2.31-0ubuntu9.4_amd64.sig "<IDA>/sig/pc/"
# IDA: File -> Load file -> FLIRT signature file -> 选择该 sig
```

说明：这是逆向辅助流程，不是漏洞利用；签名与目标版本不一致时匹配率会明显下降，必要时用 FLAIR 从同版本 libc 的 `.a` 自建签名（见关联卡）。

## 变体与关联

- **变体（无预编译签名）**：用 FLAIR 从与目标完全同版本的 libc `.a`/`.lib` 生成 `.pat`/`.sig`，见 [[tools-ida-flirt-flair-custom-library-signature]]。
- **变体（IDA 自带签名）**：IDA 自带按架构分目录的 libc/编译器签名，可先试内置 `libc.sig`；版本不符时再换 sig-database 的精确版本。
- **变体（远程目标）**：先通过泄露地址/`libc-database` 的 build id 确定远端 libc 版本，再对相同版本 libc 文件应用签名，辅助分析 gadget 与符号偏移。
- **关联**：[[tools-ida-flirt-flair-custom-library-signature]]（自定义签名生成流程）、[[binary-pwn-stack-strcpy-nul-bytewise-backward-rop-protobuf-login]]（本技巧的实际使用案例：恢复 libc 名称后定位登录循环与 strcpy）。

## 检测与防御

- **对抗视角**：这是提高逆向成本的常规手段，防守方可静态链接 + strip + 去除或篡改 `.comment` 中的 GCC 串、使用不常见编译器/优化选项（LTO）或非主流 libc（musl），使公开签名难以精确匹配；但这些只增加成本，不能阻止分析。
- **检测视角**：本身不产生网络/运行时特征；在恶意样本分析中，若样本静态链接且刻意抹掉工具链字符串，可作为反分析意图的线索。
