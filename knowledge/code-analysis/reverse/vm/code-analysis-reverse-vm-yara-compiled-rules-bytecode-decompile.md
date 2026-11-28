---
id: code-analysis-reverse-vm-yara-compiled-rules-bytecode-decompile
title: 编译后 YARA 规则逆向：go:embed 定位 arena 文件 + YARA 3.10 结构解析与栈式 VM opcode 反编译
type: scenario
domain: code-analysis
path: code-analysis/reverse/vm
technique: yara-compiled-arena-vm-bytecode-decompile
aliases:
- goby crules 提取
- YARA 反编译
- yaradec 改版
- ARENA_FILE_HEADER
- YR_RULES_FILE_HEADER
- OP_INIT_RULE
- YARA 虚拟机 opcode
- 后缀表达式转中缀
tags:
- go
- go-embed
- yara
- bytecode
- vm
- decompile
- reverse
- fingerprint
- scanner
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-15'
updated: '2026-11-15'
verification:
  verified_by: verifier-V805
  verified_at: '2026-11-15T07:40:38+08:00'
  notes: 已对照原文正文逐项核对：go:embed 明文定位、_ARENA_FILE_HEADER/YR_RULES_FILE_HEADER 结构、yara-3.10.0 版本匹配、yr_execute_code 栈式VM opcode 语义、OP_INIT_RULE→OP_MATCH_RULE 边界、后缀转中缀脚本均与原文一致；18张图托管在 images.hacking8.com 全部超时未获取（img目录为空），本卡仅依据正文核对，图中细节（opcode 截图值等）未能二次确认；dedup 仅自身匹配，APKiD/其他VM卡非同链；无版本信息。
---

## 一句话结论

Go 1.16+ 用 `go:embed` 嵌入的资源在二进制中是明文，搜索 `embed.FS`、`YARA` 等关键字即可定位扫描器内嵌的编译后 YARA 规则；Goby 的 `crules` 是 YARA 3.10.0 arena 格式，解析 `_ARENA_FILE_HEADER` 与 `YR_RULES_FILE_HEADER` 各节地址后，对 `yr_execute_code` 栈式虚拟机的 opcode（`OP_INIT_RULE`、`OP_OBJ_LOAD`、`OP_OBJ_FIELD`、`OP_PUSH`、`OP_CALL`、`OP_OBJ_VALUE`、`OP_JTRUE/OP_JFALSE`、`OP_AND/OP_OR`、`OP_MATCH_RULE`）做反编译，并把后缀表达式转成中缀，即可还原指纹规则的匹配逻辑并导出 JSON。

## 原理

- **go:embed 明文资源**：Go 1.16 引入 `embed.FS`，被嵌入的静态资源编译进二进制且通常不加密。可先搜 `embed.FS` 判断是否使用该特性，再搜 `YARA`、规则关键字或魔数定位资源 blob；样例中资源直接在二进制明文可见。
- **YARA 编译文件结构**：`yr_arena_load_stream` 先读 `_ARENA_FILE_HEADER { char magic[4]; uint32_t size; uint32_t version; }`，magic 标识 YARA、version 决定后续格式；header 之后是重定向信息，剩余字节用于地址重定位。`yr_rules_load_stream` 再把 `_YARA_RULES_FILE_HEADER` 映射为 `YR_RULES_FILE_HEADER`，其中 `DECLARE_REFERENCE` 声明了 `rules_list_head`、`externals_list_head`、`code_start`、`match_table`、`transition_table` 等引用，加载时解析为真实地址。
- **版本必须匹配**：YARA 2.0、3.0、4.x 的编译文件格式互不兼容，直接套用会解析失败；样例 crules 的头部与 `yara-3.10.0` 源码对应，因此需要下载对应版本源码阅读并调试。
- **栈式 VM**：规则执行入口为 `exec.c` 的 `yr_execute_code`，从 `code_start` 取 opcode（栈式虚拟机），`OP_HALT` 结束。`exec.h` 定义 opcode 与整数编码的对应关系；每条规则开始执行 `OP_INIT_RULE`，其参数 `YR_INIT_RULE_ARGS { rule, jmp_addr }` 指向 `YR_RULE`（含 `identifier`、`tags`、`metas`、`strings`、`ns`），`YR_META` 保存 `rule_id`、`level`、`product`、`company` 等元数据。
- **opcode 语义**：`OP_OBJ_LOAD` 载入模块（如 `fofa`）；`OP_OBJ_FIELD` 取模块字段（`body_contains`、`title_contains`、`protocol_contains`）；`OP_PUSH` 压入字符串常量；`OP_CALL`/`OP_OBJ_VALUE` 完成调用并取结果；`OP_JTRUE/OP_JFALSE` 按匹配结果跳转；`OP_AND`/`OP_OR`/`OP_NOT` 组合布尔结果；`OP_MATCH_RULE` 结束当前规则。
- **逻辑还原**：带条件跳转的规则字节码本质是后缀表达式（逆波兰式）求值。把每条规则区间内的比较结果按顺序收集，遇到 `OP_AND`/`OP_OR`/`OP_NOT` 用栈弹出操作数、拼成中缀表达式，即可还原 `and`/`or`/`!` 逻辑；复杂的规则会出现多层括号嵌套。
- **反编译器**：可基于开源的 `yaradec`（jbgalet/yaradec）改版本适配，把 opcode 地址、关联字符串（注释）和跳转目标输出为可读指令，再写脚本转中缀表达式，最终输出 JSON 供扫描器引用或规则审计。

## 触发条件

- 目标为使用 `go:embed` 嵌入安全产品规则/资源的 Go 二进制（含扫描器、EDR、指纹识别工具等），且资源未加密或可脱壳。
- 编译后规则文件的格式与可获取的 YARA 源码版本匹配（样例为 yara-3.10.0）。
- 具备动态调试环境（可对 `yr_execute_code` 下断点单步）与规则反编译器/脚本能力。
- 仅应在授权或自有产品上做规则提取与格式研究，避免侵犯商业规则库或违反许可。

## 利用步骤

1. 在二进制中搜索 `embed.FS` 确认使用 go:embed；搜索 `YARA`、规则名、`crules` 等关键字定位规则 blob。
2. 读取 blob 头部，按 `_ARENA_FILE_HEADER` 解析 magic、size、version；用版本号与已知 YARA 源码匹配（样例命中 yara-3.10.0）。
3. 阅读 `yr_arena_load_stream`/`yr_rules_load_stream`，按 `YR_RULES_FILE_HEADER` 解析 rules、externals、code_start、match_table、transition_table 各节地址（注意重定位）。
4. 对 `yr_execute_code` 下断点，单步观察 opcode 分派与栈变化，确认 `OP_INIT_RULE` 到 `OP_MATCH_RULE` 的规则边界。
5. 编写反编译器（或改 yaradec）：把 opcode 转为指令，带出关联字符串与跳转地址，输出每条规则的指令序列。
6. 对每条规则收集比较项，按后缀表达式转中缀的栈算法生成逻辑表达式，输出 JSON（产品、元数据、匹配条件）。
7. 需要直接复用规则时，可给 YARA 实现对应的 `fofa` 模块，把 `body_contains`、`title_contains` 等字段判断注册进去，再编译规则执行。

## PoC

最小 opcode 片段与还原结果（样例）：

```text
205 : OP_INIT_RULE   ; {"identifier":"rule_2","metadata":{"product":"CNPOWER-OA(OA8000)"...}}
222 : OP_OBJ_LOAD    ; fofa
231 : OP_OBJ_FIELD   ; body_contains
240 : OP_PUSH        ; /oaapp/webobjects/oaapp.woa
249 : OP_CALL        ; s
258 : OP_OBJ_VALUE
259 : OP_MATCH_RULE
```

等价规则：

```text
fofa.body_contains("/oaapp/webobjects/oaapp.woa")
```

后缀表达式转中缀（原文脚本）：

```python
def zhuanh(l):
    l.reverse()
    s, fuhao = [], ['OP_AND', 'OP_OR', 'OP_NOT']
    while l:
        x = l.pop()
        if x not in fuhao:
            s.append(x)
        else:
            r1 = s.pop()
            if x == 'OP_NOT':
                s.append("!{}".format(r1))
            else:
                r2 = s.pop()
                x = x.replace('OP_AND', 'and').replace('OP_OR', 'or')
                s.append(f"({r1} {x} {r2})")
    return s[0]
```

## 变体与关联

- Go 二进制结构与符号恢复见 [[code-analysis-reverse-go-binary-layout-symbol-recovery]]，可先用其方法定位嵌入资源与类型信息。
- 其他字节码/VM 反编译思路：[[code-analysis-reverse-vm-binary-ninja-custom-isa-architecture-plugin]]、[[code-analysis-reverse-vm-custom-ir-struct-offset-loop-lift]]、[[code-analysis-reverse-php-vld-opcode-llm-decompile]]。
- 扫描器指纹对抗与 YARA 规避：[[code-analysis-reverse-obfuscation-shellcode-mutator-yara-evasion]]；规则提取后可用于评估扫描器覆盖面或设计规避特征。
- 变体：若规则资源经过压缩/加密，先定位解压/解密函数再 dump；若产品使用自研规则格式，则按其加载器结构解析。

## 检测与防御

- 产品侧不要把高价值规则明文嵌入：对规则库加密/压缩、服务端下发或按需加载，避免 `go:embed` 直接暴露；发布前搜索二进制中的 `YARA`、规则字段关键字。
- 规则许可与合规：提取第三方商业规则可能违反许可，研究应限定在授权范围。
- 防守方可利用该技术审计恶意样本内嵌的 YARA 规则或检测逻辑，也可评估自家扫描器规则被逆向的风险。
- 检测上关注对安全产品二进制的大规模静态关键字扫描与动态调试行为（对 `yr_execute_code` 断点、异常进程附加），以及规则 blob 被批量导出。
