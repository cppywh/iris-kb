---
id: ctf-reverse-pytrans-pyinstaller-elf-linear-system-marshal-dual-grid-maze
title: Pytrans（春秋杯 2023 春季赛）：PyInstaller ELF 解包 + 原生库十元方程组门禁 + marshal/dis 还原双网格迷宫按路径取 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: pytrans-pyinstaller-elf-linear-system-marshal-dual-grid-maze
aliases:
- Pytrans
- 2023 春秋杯春季赛
- 春秋杯 Pytrans
- pyinstxtractor 解 ELF
- mylib.so check 方程组
- 十元一次方程组
- format(num,'010b') 迷宫
- footprint 迷宫路径
- 双网格取 flag
- uncompyle6 run.pyc
tags:
- ctf
- reverse
- pyinstaller
- elf
- pyc
- marshal
- dis
- linear-equations
- maze
- native-library
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-14'
updated: '2026-11-14'
verification:
  verified_by: verifier-V719
  verified_at: '2026-11-14T01:50:41+08:00'
  notes: 已对照原文全文与4/4张图片核对：IDA 识别 PyInstaller 字符串、pyinstxtractor 解包目录(run.pyc/struct.pyc/mylib.so/PYZ-00.pyz_extracted)、IDA check 11条方程系数与常数、解 511 112 821 949 517 637 897 575 648 738、marshal/dis 的 footprint 与 a/d/w/s 移动规则均一致；已修正 PoC 起点格未计入导致少首字符的问题并本机复跑路径取字符，得 flag{3eea35d-953744a-6d838d1e-f9802c-f7d10}，终点 (9,9) 正确。未验证点：未复跑原 PyInstaller 样本解包/方程组门禁全过程；CTF 无组件版本故未设 versions；frontmatter 无 sources/source_url。
---

## 一句话结论

题目是 PyInstaller 打包的 Linux ELF：用 IDA 看到 “Cannot open PyInstaller archive from executable” 字符串后，`pyinstxtractor` 解出 `run.pyc`/`struct.pyc`/`mylib.so`，`uncompyle6` 还原出 `run.py`——它接收 10 个整数、调用 `mylib.check(数组, 10)`，把返回值 `base64.b64decode → zlib.decompress → marshal.loads → exec`；逆向 `mylib.so` 的 `check` 得到 11 条覆盖 10 个未知数的线性方程，解出 10 个数字后才能拿到第二阶段代码；`dis` 反汇编这段 marshal 代码，发现它把 10 个数字各自 `format(num,'010b')` 成 10 行二进制迷宫（'0' 可走），求解从 (0,0) 到 (9,9) 的 a/d/w/s 路径，再把同一路径套到题目内嵌的 10×10 字符 footprint 网格上，逐格取字符即得 flag。

## 原理

- **PyInstaller ELF 识别与解包**：Linux 下的 PyInstaller 产物同样是 CArchive；IDA 里字符串 `Cannot open PyInstaller archive from executable (%s) or external archive (%s)` 是 `pyi_archive` 的报错，说明主逻辑不在 ELF 本身而在内嵌归档中。`pyinstxtractor.py` 解析归档，得到 `PYZ-00.pyz_extracted`、`run.pyc`、`struct.pyc`、`mylib.so` 与 Python 3.8 运行时库；`uncompyle6` 把 pyc 还原成源码。
- **原生库做门禁**：`run.py` 不直接包含核心逻辑，而是 `ctypes.cdll.LoadLibrary('./mylib.so')` 后调用 `mylib.check((c_int * len(a))(*a), len(a))`；check 内部用一串 `if (a[i] 的组合 != 常量)` 判断，等价于一个超定线性方程组——只有输入满足所有方程，check 才返回正确数据，否则返回错误串导致 base64/zlib/marshal 解码失败。门禁放在 so 里，静态分析 run.pyc 无法直接得到核心代码。
- **返回值的含义**：check 成功时返回 `base64(zlib(marshal(code_object)))`；`run.py` 依次 base64 解码、zlib 解压、`marshal.loads` 反序列化成 Python code object，再 `exec`。所以只要解出方程得到 10 个数字，程序就会打印第二阶段提示并进入迷宫校验。
- **十元一次方程组**：IDA F5 后把 `if` 链整理成 11 条方程（变量 a0..a9），系数与常数均硬编码；10 个未知数 11 条方程，解唯一且一致，高斯消元/z3 均可，解为 `511 112 821 949 517 637 897 575 648 738`。
- **marshal + dis 还原隐藏逻辑**：第二阶段不是另一份 pyc 文件，而是内存里的 code object；对 `uncompressed_data` 调用 `marshal.loads` 后 `dis.dis` 即可看到 `footprint` 常量、`xxxx000x0` 子函数与迷宫循环，再用反汇编还原伪代码。
- **双网格迷宫**：程序再次读入 10 个数字，对每个数字 `format(num,'010b')` 得到 10 位二进制串并 `list()` 成一行（'0' 可走、'1' 为墙），10 行构成 10×10 迷宫；从 (0,0) 出发，`a` 左、`d` 右、`w` 上、`s` 下，越界或撞 '1' 判错，必须走到 (9,9)。这层迷宫只负责校验路径合法性，flag 不在迷宫本身。
- **为什么 flag 在 footprint 上**：题目内嵌 `footprint` 是 10 行 10 列的可打印字符网格；把在前一层迷宫求出的同一条路径（如 `sddsdssdddwwwddsssssaaaaassddsddwdds`）在该字符网格上再走一遍，按路径顺序取字符，拼接即得 `flag{...}`——迷宫提供“怎么走”，footprint 提供“每格是什么字符”，两者组合才得到答案。

## 触发条件

- 目标为 PyInstaller 打包的 Linux ELF，主逻辑经 `marshal` 动态加载、并依赖同目录原生库（.so/.pyd）做输入校验。
- 能从 ELF 中提取 CArchive 与 pyc（pyinstxtractor/unpy2exe 等），且 pyc 版本可被反编译工具识别。
- 原生校验函数可由 IDA/Ghidra 静态还原为线性约束；输入维度不大（本例 10 个整数）。
- 第二阶段的 marshal code object 可在本地复现（先通过门禁拿到返回串，或直接从 check 的返回常量中提取）。

## 利用步骤

1. **识别打包方式**：IDA 打开 ELF，搜索 PyInstaller 特征字符串与 `PYI_PROGNAME`/`pyi_archive` 符号，确认是 PyInstaller 产物。
2. **解包**：`python2 pyinstxtractor.py pytrans.dump`；得到 `run.pyc`、`struct.pyc`、`mylib.so` 与运行时库。
3. **反编译入口**：`uncompyle6 run.pyc > run.py`、`uncompyle6 struct.pyc > struct.py`；读 run.py 得到“输入 10 个数 → mylib.check → base64/zlib/marshal/exec”的流程。
4. **逆原生门禁**：IDA 打开 `mylib.so`，定位 `check`，把连续的 `if` 判断整理成线性方程组（本例 11 条方程 / 10 个未知数），用高斯消元或 z3 求解，得到 10 个数字。
5. **过门禁**：把 10 个数字输入 `run.py`（程序会再要求输入一遍同样的数字），确认通过并出现 `input maze path:` 提示，同时拿到第二阶段代码（或按 run.py 的逻辑复现 base64+zlib+marshal 解码）。
6. **反汇编第二阶段**：`data = marshal.loads(uncompressed_data); dis.dis(data)`，还原 `footprint`、二进制迷宫构造与 a/d/w/s 移动规则；把 10 个数字按 `format(num,'010b')` 展开成 10×10 网格。
7. **解迷宫**：BFS/DFS 从 (0,0) 到 (9,9)，只走 '0' 格，得到方向序列（本例 `sddsdssdddwwwddsssssaaaaassddsddwdds`）。
8. **取 flag**：用同一方向序列在 `footprint` 10×10 字符网格上再走一遍，按经过的格子收集字符，拼接得到 `flag{3eea35d-953744a-6d838d1e-f9802c-f7d10}`。

## PoC

解包与反编译：

```bash
python2 pyinstxtractor.py pytrans.dump
uncompyle6 run.pyc > run.py
uncompyle6 struct.pyc > struct.py
```

marshal 代码反汇编：

```python
import base64, zlib, marshal, dis
scrambled = mylib.check((ctypes.c_int * len(a))(*a), len(a))  # 过方程门禁后得到
data = marshal.loads(zlib.decompress(base64.b64decode(scrambled)))
dis.dis(data)
```

方程组求解（以 numpy 为例，系数与常数来自 IDA 整理）：

```python
import numpy as np
A = np.array([
 [1,2,-1,8,-14,16,-11,-27,26,17],
 [2,1,0,1,-15,13,-24,16,-30,36],
 [-1,3,-1,7,12,-21,16,-23,25,-18],
 [0,-1,2,0,0,2,-6,9,2,-5],
 [0,3,0,-1,0,-1,1,6,-5,5],
 [0,0,1,0,1,0,0,1,-9,-5],
 [0,0,0,-1,-1,2,0,0,1,6],
 [0,0,0,0,0,0,1,-1,2,0],
 [0,0,0,0,1,0,-1,0,0,2],
 [1,1,1,1,1,-1,-1,-1,1,-1],
 [0,0,0,2,4,5,0,0,0,0],
], dtype=float)
b = np.array([14462,-2591,2517,203,3547,-7609,4884,1618,1096,711,7151], dtype=float)
print(np.linalg.lstsq(A, b, rcond=None)[0].round().astype(int))
# [511 112 821 949 517 637 897 575 648 738]
```

迷宫求解（BFS 伪代码）：

```python
rows = [format(n, '010b') for n in digits]      # 10 位二进制串为一行
start, goal = (0, 0), (9, 9)
moves = {'a': (0, -1), 'd': (0, 1), 'w': (-1, 0), 's': (1, 0)}
# 在 rows 上做 BFS，只允许进入 rows[r][c] == '0' 的格子，
# 记录路径方向串 -> 'sddsdssdddwwwddsssssaaaaassddsddwdds'
path = 'sddsdssdddwwwddsssssaaaaassddsddwdds'
fp = ['3qzqns4hj6','eeaxc!4a-%','d735_@4l6g','f1gd1v7hdm','1+$-953}81',
      'a^21vbnm3!','-#*f-e1d8_','2ty9uipok-','6r1802f7d1','9wez1c-f{0']
r = c = 0
out = [fp[0][0]]                       # 起点格 (0,0) 也属于 footprint 路径
for ch in path:
    dr, dc = moves[ch]; r += dr; c += dc
    out.append(fp[r][c])
print('flag{' + ''.join(out) + '}')    # flag{3eea35d-953744a-6d838d1e-f9802c-f7d10}
```

说明：以上为按原文结果的整理，未在本地复跑原题；BFS 代码为示意，原文路径与 flag 已给出。

## 变体与关联

- **PyInstaller 解包**：EXE 场景的 CArchive/PYZ/pyc 提取见 [[code-analysis-reverse-unpacking-pyinstaller-carchive-pyz-extract]]；反编译不全时用 pycdas 反汇编取常量见 [[code-analysis-reverse-unpacking-pycdas-constants-key-disassembly]]；marshal code object 直接逆加密算法见 [[ctf-reverse-pyinstaller-marshal-btea-xxtea-decrypt]]。
- **marshal/嵌套加载**：Base64 + 压缩 + compile/exec 多层套娃的还原见 [[code-analysis-reverse-unpacking-python-nested-marshal-consts-chain]]。
- **方程组 + 迷宫组合**：多关卡串联（哈希/KDF + 五元方程 + seed 迷宫）见 [[ctf-reverse-multi-stage-cube-fnv1a-linear-system-dynamic-maze]]；固定网格 WASD 迷宫 BFS 见 [[ctf-reverse-fixed-grid-wasd-maze-bfs-path-md5]]；像素/低半字节方向迷宫见 [[ctf-reverse-pixel-low-nibble-direction-maze-bfs]]。
- **变体**：门禁可以是线性方程组、哈希、魔方置换或自定义 VM；迷宫数据可由输入动态生成（本卡）或题目固定；flag 可直接在迷宫格上，也可像本卡一样用“同一路径走另一张字符表”隐藏——分析时注意区分“校验迷宫”与“取 flag 网格”两类数据。
- **边界**：pyc 版本与反编译工具不匹配时改用 dis/pycdas；原生库有反调试/混淆时需动态调试；方程病态或解不唯一时需结合约束（整数范围/非负）求解。

## 检测与防御

- **出题/分析视角**：PyInstaller 特征字符串、CArchive 目录、`marshal.loads` + `exec`、`format(num,'010b')` 的二进制网格、同时存在“迷宫校验”和“字符 footprint”两套 10×10 数据，是本类题的高价值特征。
- **分析建议**：先解包再看入口 pyc，遇到原生库校验优先 F5 成方程组；第二阶段代码在内存/返回串中，用 marshal.loads + dis 比找文件更快；迷宫题先确认坐标系、可走字符与起终点，再 BFS。
- **防御视角**：PyInstaller 与 marshal 只是打包/序列化，不提供代码保密；把核心逻辑放在原生库并加方程门禁只增加静态分析成本，动态调试仍可还原。真实软件不应依赖此类“校验迷宫”作为许可/反调试机制。
