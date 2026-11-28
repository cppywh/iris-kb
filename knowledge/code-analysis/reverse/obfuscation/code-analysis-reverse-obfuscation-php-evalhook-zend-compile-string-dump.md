---
id: code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump
title: PHP 扩展 hook zend_compile_string 自动 dump eval 明文：多层混淆与 call_user_func 间接 eval 的通用还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: php-evalhook-zend-compile-string-dump
aliases:
- evalhook
- zend_compile_string hook
- PHP eval 自动 dump
- 多层混淆还原
- PHP 扩展 hook eval
tags:
- php
- obfuscation
- deobfuscation
- eval
- hook
- zend
- extension
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V850
  verified_at: '2026-11-16T08:29:09+08:00'
  notes: 已对照原文与22张图核对：原文 evalhook 扩展代码（zend_compile_string 保存/替换/恢复、strstr(filename,"eval()'d code") 打印 source_string、PHP5 TSRMLS 风格）与卡片 PoC 一致；图05 CyberChef base64+zlib 手工解出 phpinfo、图06 evalhook.so 运行输出多层 eval 明文、图21/22 phpize 编译流程均对应。已修正结论：替换的是 zend_compile_string（zend_include_or_eval 同理），避免写成同时 hook 两个。原文以 PHP5.6 演示、PHP7 空字符差异已注明；无产品版本，未设 versions。dedup 与 3 张 eval 壳卡 related 方法不同；dup-scan 无本卡 pair。未本地编译扩展复现。
---

## 一句话结论

PHP 混淆壳无论套多少层、用 `call_user_func`/`call_user_func_array` 怎么间接调用，最终都要把明文交给 Zend 引擎的 `zend_compile_string`（eval）或 `zend_include_or_eval`；编写一个 PHP 扩展在 `PHP_RINIT` 保存并替换 `zend_compile_string` 指针（`zend_include_or_eval` 同理），在 `filename` 含 `eval()'d code` 时打印 `source_string`，就能在引擎层一次性捕获所有 eval 明文，无需逐层改 `echo`、也不怕样本使用自定义解码函数。

## 原理

- **混淆的终点是引擎**：无扩展类 PHP 保护通常把代码压缩、变量/函数名换成非打印字符、再用 base64/异或/gzinflate 等编码；运行时最后一步必然 `eval`（或 `assert`/`include`）把解码结果交给 Zend 引擎。无论前面有多少层自定义函数，明文都会出现在 `zend_compile_string` 的入参里。
- **hook 引擎函数指针**：PHP 扩展在 `PHP_RINIT` 中保存原始 `zend_compile_string` 指针并替换为自己的包装函数，在 `PHP_RSHUTDOWN` 中恢复。包装函数判断 `filename` 是否包含 `eval()'d code`，是则把 `source_string`（zval 字符串）原样打印，再调用原函数继续编译执行；`zend_include_or_eval` 同理可覆盖 `include`/`eval` 路径。
- **为什么比“eval 改 echo”更通用**：改 echo 需要逐层识别并改写调用表达式，遇到 `call_user_func('eval', ...)`、动态函数名、`assert`、多层嵌套时容易漏；引擎 hook 对上层写法透明，只要最终进入编译阶段就能抓到，而且不会改变样本逻辑。
- **手工辅助手段**（无扩展环境）：格式化代码后找文件里最后执行的一步（通常是 `eval(...)` 或 `call_user_func(_array)`），直接把参数打印出来；PHP 的 `base64_decode` 会忽略不在 base64 表中的字符，因此非打印字符不影响解码，但 PHP 7 遇到空字符可能报错，可用 PHP 5.6 跑样本；CyberChef 的 From Base64（Remove non-alphabet chars）+ Zlib Inflate 可快速解出简单壳。
- **适用边界**：hook 获取的是“交给 eval 的 PHP 明文”，对源码混淆类与扩展解密后的源码都有效；若保护方案直接执行 opcode 且不经过字符串编译（ZendGuard/ionCube/SourceGuardian/Swoole Compiler 等），需要改为 hook `zend_execute` 拿 opcode 再反编译，不能直接还原源码。

## 触发条件

- 目标 PHP 混淆样本在隔离环境中可运行，且能编译/加载与目标 PHP 版本匹配的扩展（原文以 PHP 5.6 Docker 环境演示）。
- 有 PHP 开发头文件与 `phpize`/`configure`/`make` 工具链（`php:5.6` 镜像内安装 libtool 即可）。
- 样本未被额外反调试/完整性校验阻止加载扩展；加载顺序问题可通过修改 PHP 源码 `Zend/zend_language_scanner.c` 的 `compile_file` 规避。

## 利用步骤

1. 准备扩展源码（见 PoC），实现 `zend_compile_string` 的 save/replace/restore 与明文打印。
2. 在 `php:5.6` 容器内 `phpize` → `./configure --enable-evalhook` → `make`，产物在 `modules/`。
3. 用 `php -d extension=<path>/evalhook.so -f <sample.php>` 运行样本，捕获 `------eval------` 标记之间的明文。
4. 对多层嵌套样本重复运行或让 hook 持续打印每一层；输出即源码（可能含 `<?php`），保存后审读。
5. 无扩展时先用手工法：格式化代码 → 找最后 `eval`/`call_user_func` → 打印参数 → 用 CyberChef 的 base64+zlib 逐步解。
6. 审读还原源码中的后门特征（`eval`、`assert`、`system`、`file_put_contents`、`$_POST/$_GET` 等），并保存样本哈希与每层输出。

## PoC

```c
/* evalhook.c 核心：hook zend_compile_string */
static zend_op_array* (*old_compile_string)(zval *source_string, char *filename TSRMLS_DC);

static zend_op_array* evalhook_compile_string(zval *source_string, char *filename TSRMLS_DC)
{
    if (strstr(filename, "eval()'d code")) {
        printf("\n------eval------\n%s\n------eval------\n", Z_STRVAL_P(source_string));
    }
    return old_compile_string(source_string, filename TSRMLS_CC);
}

PHP_RINIT_FUNCTION(evalhook) {
    old_compile_string = zend_compile_string;
    zend_compile_string = evalhook_compile_string;
    return SUCCESS;
}
PHP_RSHUTDOWN_FUNCTION(evalhook) {
    zend_compile_string = old_compile_string;
    return SUCCESS;
}
```

```bash
# 在 php:5.6 容器内编译并使用
phpize
./configure --enable-evalhook
make
php -d extension=/ext/modules/evalhook.so -f /ext/shell.php
```

## 变体与关联

- 手工/脚本逐步剥壳：`eval` 改 `echo` + `ob_start` 递归见 [[code-analysis-reverse-obfuscation-php-eval-gzinflate-echo-unwrap]]；静态 base64/gzinflate 还原见 [[code-analysis-reverse-obfuscation-php-gzinflate-strtr-base64-unwrap]]；自定义解码函数变体见 [[code-analysis-reverse-obfuscation-php-eval-chr-shift-custom-decoder]]。
- opcode 保护：hook `zend_execute` 取 opcode 后用 VLD/LLM 反编译见 [[code-analysis-reverse-php-vld-opcode-llm-decompile]]；Zend Guard 文件识别与 SeayDZend 还原见 [[code-analysis-reverse-unpacking-zend-guard-seaydzend-restore]]。
- 扩展加密源码还原：php-beast 文件头与 AES key 的逆向见 [[code-analysis-reverse-unpacking-php-beast-extension-header-aes-key]]；自定义 Zend 扩展 RC4 解密链见 [[web-php-rce-zend-extension-rc4-compile-file-encrypted-webshell]]。
- 变体：hook `zend_include_or_eval` 可覆盖 include/require 路径；对 CLI 脚本可直接改 PHP 源码 `compile_file` 避免扩展加载顺序问题。

## 检测与防御

- **防御方视角**：源码混淆/`eval` 壳只是提高阅读成本，不能作为保护边界；需要真正的源码保护时应使用 opcode/虚拟机方案并保护密钥，不要依赖可逆的用户态编码。
- **检测**：监控生产 PHP 是否加载未知扩展（phpinfo/`get_loaded_extensions`、extension_dir 变化）、异常 `eval` 行为与大量字符串编译；对网站目录中的可疑 `eval(base64_decode(...))` 文件做静态扫描与隔离。
- **响应**：发现 evalhook 类扩展或分析工具落地时，回收样本、检查同目录其他文件与 WebShell 痕迹；恢复前先备份原始混淆样本与哈希。
