---
id: binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery
title: pyjail 删改内建/模块后的恢复：importlib.reload(__builtins__) 复活被删函数、del sys.modules['os'] 重导入洗掉污染、借已加载模块 __builtins__ 取原始命名空间
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-reload-builtins-sys-modules-recovery
aliases:
- reload 恢复被删内建
- importlib.reload(__builtins__)
- del sys.modules os 重新导入
- 沙箱污染 sys.modules 绕过
- types.__builtins__ 原始 builtins
- exec 命名空间沙箱 绕过
tags:
- python
- pyjail
- sandbox-escape
- builtins
- sys-modules
- reload
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V708
  verified_at: '2026-11-13T22:45:11+08:00'
  notes: 已对照原文核对；reload/importlib.reload(__builtins__)、del sys.modules['os'] 重导入、types/string.__builtins__ 三路径均与原文一致；reload(__builtins__) 需 __builtins__ 为模块且 Py3 需 importlib，卡内已注明；未在目标版本实测
---

## 一句话结论

沙箱如果只是“删除 builtins 里的函数名 / 把 `sys.modules['os']` 替换成字符串 / 给 `exec` 传一份删减过的 `__builtins__` 副本”，都不是真正的隔离：`importlib.reload(__builtins__)` 可重新执行 builtins 模块初始化、把被 `del` 的 `eval` 等函数复活；`del sys.modules['os']` 后再 `import os` 会让 import 机制重新加载模块、洗掉字符串污染；而 `exec` 命名空间沙箱里通过 `__import__('types').__builtins__`（或 `string` 等已导入模块）能拿到启动时留下的原始 builtins 字典，直接执行任意命令。

## 原理

- **builtins 是模块对象而非只读常量**：`__builtins__.__dict__['eval']` 可被 `del`。Python 2 中 `reload(__builtins__)`、Python 3 中 `importlib.reload(__builtins__)` 会重新执行 builtins 模块的初始化，把被删的内建函数重新写入其 `__dict__`；因此“先删函数再禁 import”的沙箱必须在删除后同时禁用 reload/importlib，否则可恢复。
- **import 缓存可被清洗**：`sys.modules` 是导入缓存，`import os` 先查缓存。若沙箱把 `sys.modules['os']` 改成字符串（甚至影响 `subprocess` 等依赖 os 的库），`del sys.modules['os']` 后再 `import os` 会走完整加载流程得到干净的模块对象，之后 `os.system('ls')` 正常可用。
- **exec 命名空间隔离不隔离引用**：`exec(code, {'__builtins__': sandboxed_dict})` 只替换了传给 exec 的全局字典；模块对象自身的 `__dict__` 里保存的 `__builtins__` 仍指向解释器真实 builtins。`__import__('types').__builtins__`、`__import__('string').__builtins__` 都能取回原始字典（其中含未删除的 `open`/`__import__`），从而逃逸。
- **为什么成立**：Python 的模块初始化只执行一次、builtins 是进程级共享对象、exec 的全局参数只是名字解析的起点而非安全边界；凡是有机会执行任意表达式，就能通过对象图回到真实运行时。
- **保底路径**：连这些恢复入口都没有时，仍可沿 `().__class__.__base__.__subclasses__()` 找 `_wrap_close`/`BuiltinImporter` 等类的 `__init__.__globals__` 取回 builtins/os（见库内子类遍历卡）。

## 触发条件

- 沙箱通过 `del __builtins__.__dict__[...]` 删除内建函数，但仍暴露 `reload`/`importlib`（或 exec 环境可 import）。
- 沙箱通过改写 `sys.modules` 污染模块，但允许 `del sys.modules[...]` 与重新 import。
- 沙箱用 `exec(..., {'__builtins__': 删减副本})` 做“命名空间隔离”，且可 import 任意已加载标准库模块。
- 攻击者能执行任意 Python 表达式（eval/exec/计算器类题目）。

## 利用步骤

1. 判断沙箱类型：被删的是 builtins 名字、被污染的是 sys.modules，还是 exec 的 `__builtins__` 副本。
2. 删除型：Py2 `reload(__builtins__)`；Py3 `import importlib; importlib.reload(__builtins__)`，然后调用被删函数。
3. 污染型：`del sys.modules['os']; import os; os.system('ls')`；`subprocess` 等因 os 污染报错的库会随之恢复。
4. exec 副本型：`__import__('types').__builtins__` 取原始字典，再 `__builtins__['__import__']('os').system('ls')`。
5. 全禁型：退回子类遍历（`().__class__.__base__.__subclasses__()` → `__init__.__globals__` → `__builtins__`）。

## PoC

```python
# 1) 删除 builtins 函数后用 reload 恢复（Py2 / Py3）
del __builtins__.__dict__['eval']
import importlib
importlib.reload(__builtins__)          # Py2: reload(__builtins__)
__builtins__.__dict__['eval']          # <built-in function eval> 已恢复

# 2) sys.modules 被污染后重新导入
sys.modules['os'] = 'not allowed'
del sys.modules['os']
import os
os.system('ls')

# 3) exec 命名空间沙箱：拿已加载模块的原始 __builtins__
eval("__import__('types').__builtins__['__import__']('os').system('ls')",
     {'__builtins__': {}})             # 传空 builtins 仍能逃逸
```

## 变体与关联

- `del sys.modules['__main__']`/清空全部 `sys.modules` 的沙箱（hxp audited）可改用 `gc.get_objects()` 找 module 对象恢复（原文注明在 Python 3.11/3.8.10 会触发 gc audit hook，版本相关）。
- `__loader__.load_module('os')` 也是恢复/导入模块的替代入口，且不触发部分审计钩子（见关联卡 audit hook 绕过）。
- 与库内 `binary-pwn-sandbox-escape-python-jail-subclass-traversal`、`binary-pwn-sandbox-escape-python-audit-hook-bypass`、`binary-pwn-sandbox-escape-python-builtins-none-list-dict-alias` 互补：本篇是“删/污染后的恢复路径”，后两者是“绕过与回溯路径”。

## 检测与防御

- 删除 builtins 函数的同时必须禁用 `reload`/`importlib`/`__import__`/`sys`，并在删除后冻结内置命名空间（无法仅靠 del 实现安全沙箱）。
- 不要用改写 `sys.modules` 作为安全措施；用独立进程 + seccomp/容器隔离，或 RestrictedPython/AST 白名单等真正限制语法与对象访问。
- exec 命名空间不是安全边界：需要同时清空可 import 模块并禁用 `__builtins__` 引用链，否则应改用进程级沙箱。
