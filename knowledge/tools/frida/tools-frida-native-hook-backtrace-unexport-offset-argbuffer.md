---
id: tools-frida-native-hook-backtrace-unexport-offset-argbuffer
title: Frida Native Hook 定位技巧：Thread.backtrace 调用栈回溯、未导出函数 base+偏移（Thumb +1）与 onLeave 回读参数缓冲区
type: scenario
domain: tools
path: tools/frida
technique: frida-native-hook-backtrace-unexport-offset-argbuffer
aliases:
- Thread.backtrace
- Backtracer.ACCURATE
- DebugSymbol.fromAddress
- 未导出函数 hook
- base+offset Thumb +1
- args 指针保存回读
- Interceptor 拦截器
tags:
- frida
- native
- android
- jni
- hook
- backtrace
- interceptor
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V780
  verified_at: '2026-11-14T19:34:04+08:00'
  notes: 已对照原文与全部18张截图核对：img02-06 平安样本 CheckString 导出 hook，retval 0x0→0x1 后界面验证通过；img09-12 ifeng 7.45.1 的 NativeSecureparam.readMD5Key 导出函数与 libifeng_secure.so 加载一致；img13-18 Tencent2016A sub_1634→sub_1498 调用、sub_1498 反汇编 PUSH {R4-R7,LR} 为 Thumb，原文 base.add(0x1498+1) 与 onEnter 存 args[0]/onLeave readUtf8String 回读与卡一致。dedup 推荐 new，最近候选 tools-frida-native-hook-export-unexport-retval-constructor（related 0.94）仅覆盖基础地址定位与 retval 改写，本卡的 Thread.backtrace/DebugSymbol、Thumb +1、参数缓冲区回读为其增量，保留并列。未验证点：未在本机复跑 Frida；ifeng 7.45.1 仅为目标应用版本，非受影响版本，未设 affected_versions。
---

## 一句话结论

对 Android JNI/native 函数做 Frida hook 时，可在 `onEnter` 用 `Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress)` 打印 native 调用栈定位调用者；未导出函数用 `Module.findBaseAddress(so)` 加 IDA 偏移定位（32 位 ARM Thumb 函数偏移需 +1）；对输出型参数在 `onEnter` 保存 `args[n]` 指针、在 `onLeave` 用 `Memory.readUtf8String/readCString` 回读缓冲区，并结合 `retval` 判断结果，可在不重打包的前提下还原校验逻辑、提取 native 生成的密钥或注册码。

## 原理

- **JNI 参数布局**：`Interceptor.attach` 的 `args` 中，`args[0]` 是 `JNIEnv*`，`args[1]` 是 `jclass`（静态 native 方法）或 `jobject`（实例方法），从 `args[2]` 起才是 Java 层传入的参数；业务字符串、数组指针都从这里取。
- **导出 vs 未导出**：导出函数在 `.so` 的 Exports 表可见，`Module.findExportByName(so, "函数名")` 直接取地址；未导出函数不在符号表，需要 IDA 中记录的偏移，`Module.findBaseAddress(so).add(offset)` 计算运行时地址。
- **Thumb 位**：32 位 ARM 上函数可能以 Thumb 指令集编译，此时函数指针最低位为 1；原文 hook `libCheckRegister.so` 的 `sub_1498` 时用 `base.add(0x1498 + 1)`。ARM64/x86 不存在该 +1 约定，照抄会偏移。
- **调用栈回溯**：`Thread.backtrace(this.context, Backtracer.ACCURATE)` 在 hook 点基于 unwind 信息回溯 native 调用栈，`DebugSymbol.fromAddress` 把每层地址解析为「模块名+偏移/符号」。当被 hook 的函数很短、被多处复用，或需要反向确认上层调用者（如哪个 Java native 方法触发了它）时，回溯比只看参数更有定位价值。
- **输出型参数回读**：被调函数常把结果写入调用方提供的缓冲区（`char*`/`jbyteArray`），这些指针只在调用期间有效；在 `onEnter` 把 `args[n]` 存入闭包变量，`onLeave` 时函数已写完，再用 `Memory.readUtf8String(ptr)`/`Memory.readCString(ptr)` 读出结果，同时打印 `retval`（如返回长度/状态码）。
- **Interceptor 语义**：`attach` 挂回调；`replace` 整体替换目标方法；`revert` 还原；`detachAll` 分离全部；`flush` 强制提交待定更改（如在通过 `NativeFunction` 调用刚 hook 的方法前）。
- **为什么可行**：Frida 在运行时改写函数入口/返回路径，不需要重打包或签名；地址定位、调用栈与参数内存都来自活进程，能直接观察真实执行路径。

## 触发条件

- 目标 App 的关键校验/密钥生成/注册码逻辑在 `.so` 中，且已通过 `System.loadLibrary` 加载。
- 设备已 Root 或可运行 frida-server；目标未启用强反调试/反 Frida。
- 能通过 JADX 找到 native 方法名与 so 名，并用 IDA 确认导出符号或函数偏移。
- 存在可用的 unwind 信息（ACCURATE 回溯依赖栈展开；strip 严重的 so 可能只能得到模块+偏移，或需退回 FUZZY）。

## 利用步骤

1. 在 JADX 中按界面错误提示/关键字全局搜索，沿 `onClick` 等入口找到 native 方法声明与 `System.loadLibrary("xxx")` 的库名。
2. IDA 打开对应 `.so`：在 Exports 表确认函数是否导出；未导出则在 Functions 窗口定位目标函数（如 `sub_1498`）及其调用方，记录文件偏移。
3. 写 hook：导出函数用 `Module.findExportByName`；未导出用 `Module.findBaseAddress + 偏移`（32 位 ARM Thumb 偏移 +1）。
4. `onEnter` 打印 `args`/字符串参数，并加入 `Thread.backtrace(...).map(DebugSymbol.fromAddress)` 观察调用栈；需要输出缓冲区时保存 `args[n]`。
5. `onLeave` 读取保存的缓冲区指针内容并打印 `retval`；若目标是绕过校验，用 `retval.replace(<期望返回值>)`。
6. 通过界面提示、网络请求参数（如 `sn`）或日志验证 hook 效果；偏移随版本变化时重新用 IDA 确认。

## PoC

导出函数 hook + 栈回溯 + 改返回值（原文平安样本，验证函数返回 1 时界面显示验证通过）：

```javascript
Java.perform(function () {
    var p = Module.findExportByName("libcyberpeace.so",
        "Java_com_testjava_jack_pingan2_cyberpeace_CheckString");
    Interceptor.attach(p, {
        onEnter: function (args) {
            send(Thread.backtrace(this.context, Backtracer.ACCURATE)
                .map(DebugSymbol.fromAddress).join("\n"));
        },
        onLeave: function (retval) {
            send("retval: " + retval);
            retval.replace(1);              // 0 -> 1，界面显示「验证通过!」
        }
    });
});
```

未导出函数（base+偏移，Thumb +1）并回读输出缓冲区（原文 Tencent2016A 注册码样本）：

```javascript
Java.perform(function () {
    var base = Module.findBaseAddress("libCheckRegister.so");
    var fn = base.add(0x1498 + 1);          // 32 位 ARM Thumb 函数
    var outBuf;
    Interceptor.attach(fn, {
        onEnter: function (args) {
            outBuf = args[0];               // 保存输出缓冲区指针
            send("input: " + Memory.readCString(args[1]));
        },
        onLeave: function (retval) {
            send("ret: " + retval.toInt32());
            send("result: " + Memory.readUtf8String(outBuf));
        }
    });
});
```

导出函数读参数与返回值（原文 ifeng `readMD5Key`，用于定位 `sn` 生成链）：

```javascript
Java.perform(function () {
    var f = Module.findExportByName("libifeng_secure.so",
        "Java_com_ifeng_daemon_facade_NativeSecureparam_readMD5Key");
    Interceptor.attach(f, {
        onEnter: function (args) {
            send("args: " + args[0] + ", " + args[1] + ", " + args[2]);
        },
        onLeave: function (retval) { send("retval: " + retval); }
    });
});
```

## 变体与关联

- **Interceptor 变体**：`Interceptor.replace` 直接替换整段实现（适合函数很短或需完全接管）；`revert` 回滚；`flush` 在 `NativeFunction` 主动调用前确保更改已提交。
- **地址定位变体**：`Module.getExportByName`、`RegisterNatives` 动态注册枚举（JNI 方法不按 `Java_` 命名时的另一条路）、`dlopen/dlsym` 跟踪；C++ mangled 名先用 `c++filt` 还原。
- **回溯变体**：`Backtracer.FUZZY` 在 unwind 信息缺失时按栈扫描；也可只取返回地址数组再离线对照 IDA。
- **关联**：[[tools-frida-native-hook-export-unexport-retval-constructor]]（同类的导出/未导出地址定位与 retval 修改，本卡补充调用栈回溯、Thumb +1 与参数缓冲区回读）、[[tools-frida-art-registernatives-dynamic-so-offset-locate]]（动态注册场景的 so 偏移定位）、[[mobile-android-unidbg-dynamic-jni-registernatives-abstractjni]]（unidbg 模拟执行同一类 JNI 函数）、[[mobile-android-frida-hook-native-key-material-precomputed-mapping]]（native 密钥材料 hook 的应用）。
- **边界**：强反调试/反 Frida 会让 attach 失败或进程退出；so 被 strip 且无 unwind 信息时 ACCURATE 回溯退化；未导出函数偏移随版本变化，需按版本重新确认；Android 高版本对 frida-server 的注入检测更严格。

## 检测与防御

- **检测**：Frida server 端口/进程/线程/maps 特征；`libart.so`/`libc.so` 等被 inline hook（函数头被改）；native 校验函数返回值异常恒定；进程出现 `Thread.backtrace`/unwind 相关异常行为。
- **防御**：反调试/反 Frida（检测 27042 端口、frida 线程名、`/proc/self/maps` 中的 frida-agent）；strip 符号并去除 unwind 信息（抬高回溯与偏移定位成本）；关键校验放服务端或做多路一致性校验，不只依赖本地返回值。
- **加固**：OLLVM/字符串加密、代码段只读（W^X）、完整性校验、SELinux 限制 ptrace；对高风险应用禁用调试构建的 hook 入口。
