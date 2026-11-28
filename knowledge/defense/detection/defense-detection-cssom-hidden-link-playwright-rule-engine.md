---
id: defense-detection-cssom-hidden-link-playwright-rule-engine
title: 基于 CSSOM 的暗链自动检测：Playwright 遍历 DOM 取 getComputedStyle 序列化，YAML 规则按 own/children/father/brother 关系与比较符匹配隐藏链接
type: scenario
domain: defense
path: defense/detection
technique: cssom-hidden-link-detection-playwright-yaml-rules
aliases:
- CSSOM 暗链检测
- 暗链检测规则引擎
- getComputedStyle 隐藏链接
- Playwright 暗链爬虫
- 黑帽 SEO 暗链识别
- 隐藏外链检测
- position/display/visibility 暗链
tags:
- defense
- detection
- dark-link
- hidden-link
- seo-spam
- cssom
- dom
- playwright
- headless-browser
- yaml
- rule-engine
- web-tampering
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-14'
verification:
  verified_by: verifier-V712
  verified_at: '2026-11-14T00:12:52+08:00'
  notes: 已对照原文核对（原文无图）；traverseDOMTree 采集字段、六类 YAML 规则示例、own/children/father/brother/father-brother 关系与 check 逻辑均与原文代码一致；= 比较符为 contains 大小写不敏感包含匹配与原文 checkOneCssRule 一致；原文规则集未把 display=none/iframe/meta 全部实现为规则，卡内局限段已如实标注；Playwright evaluate 调用为原文写法的等价精简
---

# 一句话结论

暗链检测不应只看"页面里有没有敏感词"，而应判断链接是否"看不见"：用 Playwright 等无头浏览器渲染页面并执行 JS，递归遍历 DOM 对每个元素取 `window.getComputedStyle` 的最终计算样式（display/visibility/color/background-color/font-size/position/top/left/z-index/width/height 等）与标签属性（href/src/content/http-equiv/scrollamount/scrolldelay/frameborder 等）序列化成 CSSOM JSON；再以 YAML 规则描述隐藏特征（比较符 `>`、`<`、`=`），按 `own/children/father/brother/father-brother` 节点关系匹配"href/src 等于目标链接的 A 标签（或其父/子/兄弟）"，即可自动化发现 position 移出视口、display/visibility 隐藏、同色/透明文字、字号 0、极速跑马灯、z-index 遮挡、0 尺寸 iframe 等各类暗链。

# 原理

- **暗链的判定标准**：违规链接分为外链、内链、死链和暗链；暗链除了内容违规，还必须同时具备"对访客不可见、对爬虫可见"的"暗"特征，典型用途是黑帽 SEO 向目标站点输送权重/流量。因此检测的核心不是关键词黑名单，而是"该链接在渲染后是否可见"。
- **常见隐藏手法（规则来源）**：
  - CSS 位置：`position:absolute; top:-999px; left:-999px` 移出可视区；
  - 显示属性：`display:none`、`visibility:hidden`；
  - 颜色/字号：`color` 与背景色相同（`#ffffff`、`white`）、`color:transparent`、`font-size:0`；
  - 跑马灯：`<marquee scrollamount>` 极大（速度快过人眼）或 `scrolldelay` 极大（长时间不出现在屏幕）；
  - 层叠遮挡：外层 div `z-index` 很大、遮住后面的链接；
  - 0 尺寸 iframe：`width/height=0`、`frameborder=0` 隐藏内联框架；
  - JS 写入/改写样式：`document.write("<div style='display:none'>")` 包裹链接，或 `getElementById(...).style.display="none"` 运行时隐藏；
  - 跳转类：`setTimeout` 极短时间后跳转到正常页面、`meta http-equiv=refresh` 带暗链；
  - meta 关键词：`meta name=keywords` 堆砌违规词，并用十进制/十六进制 HTML 编码或 HTML 实体编码逃避不做解码的静态爬虫。
- **为什么用 CSSOM 而不是静态 HTML**：①CSS 可能来自外部样式表/类选择器/前端框架，仅看标签 inline style 无法得知最终是否可见；`getComputedStyle` 返回浏览器层叠计算后的最终值。②`document.write`/JS 动态改样式、动态插入的节点在原始 HTML 中不存在，只有真正渲染并执行 JS 后 DOM/CSSOM 才完整——这正是无头浏览器 `page.evaluate` 的优势。③统一的 JSON 结构便于规则引擎处理。
- **序列化结构**：递归 `traverseDOMTree(node)`，对每个 `ELEMENT_NODE` 输出 `tag_name`、`href/src`、`content/http-equiv/language`、`frameborder`、`scrollamount/scrolldelay`、计算样式字段和 `children[]`；检测器再为每个节点补 `father` 引用以支持祖先关系。
- **规则引擎设计**：YAML 规则解析为 `DarkCheckRule{ruleName, description, nodes[]}`，每层 `DarkCheckRuleNode{nodeName, cssRules[], tagRules[]}`；节点关系决定从哪个元素取特征：`own`（当前 A 标签）、`children`（其子节点，如 a 内 img）、`father`（祖先，如包裹的隐藏 div）、`brother`（兄弟）、`father-brother`（父级的兄弟，如带大 z-index 的遮挡层）；同一节点内所有 css_rules/tag_rules 全部满足、且规则内所有 nodes 全部满足才算命中。比较符约定：`>n`、`<n`、`=字符串`（包含匹配，大小写不敏感）。
- **检测入口**：真正值得检测的是"指向目标链接的隐藏引用"——遍历 CSSOM 找到 `tag_name` 为 A 且 `href`/`src` 等于待监测目标 URL 的节点，再套用所有规则；命中即输出 `规则名-描述`，用于人工复核或批量告警。这样既可用于发现"本站被植入的、指向黑帽站点的暗链"，也可用于反向监测"哪些外部站点在偷偷给自己导流"。
- **局限**：原文规则对"颜色与背景色相同"用字面量比较（`=#ffffff`/`=white`），实际应解析祖先链求出有效背景色再比对 RGB；z-index 遮挡检测依赖 `father-brother` 的阈值规则，未做几何重叠计算；iframe 0 尺寸、meta 关键词解码、跳转类暗链只列出了特征，未全部实现为规则；JS 按 UA/Referer 做cloaking、定时延迟插入、CSS 动画隐藏等高级手法需要更多规则或渲染时序控制。

# 触发条件

- 需要检测的站点/页面可被无头浏览器访问并执行 JavaScript（Playwright + Chromium 环境），能等待网络与渲染稳定。
- 有明确的目标链接（本站域名或需监测的黑帽站点 URL）用于匹配 A 标签的 href/src。
- 有可维护的 YAML 规则集；页面结构变化时需要补充规则。
- 仅用于授权监测、取证或自有站点巡检；大规模爬取需遵守目标站点策略与法律边界。

# 利用步骤

1. 准备 Playwright（或 Selenium/Puppeteer）环境与浏览器内核；配置页面加载等待（load/networkidle）确保 JS 执行完成。
2. 在页面上下文注入遍历脚本：对每个元素调 `getComputedStyle`，采集 tag_name、href/src、content/http-equiv/language、scrollamount/scrolldelay、frameborder、background-color、color、display、font-size、height/width、left/top、position、visibility、z-index，递归 children，返回 JSON。
3. 在检测器侧为节点补 father 指针并保留 children 树；确定目标 URL。
4. 编写/维护 YAML 规则：按隐藏手法定义 `node_name`（own/children/father/brother/father-brother）、`css_rules`（如 `display =none`、`font_size =0`、`color =transparent`、`top <0`、`z_index >100`）与 `tag_rules`（如 marquee 的 `scrollamount >100`、`scrolldelay >100`）。
5. 解析 YAML 为规则对象（SnakeYAML → Map → Jackson POJO 即可）。
6. 遍历 CSSOM 树，对每个 A 标签判断 href/src 是否等于目标 URL；命中则逐条规则执行：先按 node 关系定位元素，再逐条比较 css/tag 规则（数值用 toInt、字符串用 contains 忽略大小写），全部满足则记录命中。
7. 输出命中列表（规则名 + 描述 + 页面 URL + 节点路径），接入告警/报表；对误报补充例外规则。
8. 定期复扫并对新增隐藏手法扩展规则（例如增加祖先背景色解析、遮挡几何计算、iframe 内容递归渲染）。

# PoC

页面侧采集（原文 `traverseDOMTree` 的核心字段，精简）：

```js
function traverseDOMTree(node) {
  if (node.nodeType !== Node.ELEMENT_NODE) return null;
  const e = node, s = window.getComputedStyle(e);
  const ans = {
    tag_name: e.tagName, href: e.href, src: e.getAttribute('src') || '',
    attribute_content: e.getAttribute('content') || '',
    http_equiv: e.getAttribute('http-equiv') || '',
    scroll_amount: e.getAttribute('scrollamount') || '',
    scroll_delay: e.getAttribute('scrolldelay') || '',
    frameborder: e.getAttribute('frameborder') || '',
    background_color: s['background-color'], color: s['color'],
    display: s['display'], visibility: s['visibility'],
    font_size: s['font-size'], position: s['position'],
    top: s['top'], left: s['left'], width: s['width'],
    height: s['height'], z_index: s['z-index'], children: []
  };
  for (const c of node.children) { const r = traverseDOMTree(c); if (r) ans.children.push(r); }
  return ans;
}
// Playwright: const cssom = await page.evaluate(traverseDOMTree, document.documentElement);
```

规则示例（YAML）：

```yaml
rule_name: 'position位置类暗链'
nodes:
  - node_name: 'own'
    css_rules:
      - { css_name: 'position', value: '=absolute' }
      - { css_name: 'top', value: '<0' }
      - { css_name: 'left', value: '<0' }
```

```yaml
rule_name: 'marquee类暗链'
nodes:
  - node_name: 'father'
    tag_rules:
      - { tag_name: 'marquee', attribute_name: 'scrollamount', attribute_value: '>100' }
```

匹配核心（伪代码）：

```text
if node.tag_name == "A" and (node.href == target or node.src == target):
    for rule in rules:
        if all(check_node(n, node) for n in rule.nodes): report(rule.rule_name)
check_node(n, cur):
    target = cur            if n.node_name == "own"
           = any(child)     if n.node_name == "children"
           = ancestors(cur) if n.node_name == "father"
           = siblings(cur)  if n.node_name == "brother"
           = siblings(parent(cur)) if n.node_name == "father-brother"
    满足全部 css_rules/tag_rules 的元素即返回 true
```

# 变体与关联

- 人工排查视角：[[defense-incident-response-hidden-link-source-dom-triage]]（meta 关键词堆砌、a>img 外链、空页面暗链的手工识别与溯源）；本卡是其自动化、规则化版本，并能覆盖 JS 动态隐藏与计算样式。
- 站点完整性：[[defense-detection-awd-webroot-realtime-integrity-monitor-auto-restore]]（文件级基线监控可发现模板被写入，但发现不了数据库/运行时注入的暗链，两者互补）。
- 同类思路可扩展到：隐藏 iframe/弹窗/赌博跳转、页面 cloaking（对爬虫与访客返回不同内容）、暗链网络测绘（用注入资源的独特路径到测绘引擎做 body 检索）。
- 规则集可持续扩展：颜色需解析祖先背景色；z-index 需计算遮挡几何；iframe 需递归渲染其文档；meta 关键词需做 HTML 实体/十进制/十六进制解码后再匹配。

# 检测与防御

- 本卡本身是检测能力，防御侧配套：对模板/数据库写入权限最小化、文件与页面完整性基线监控、发布前扫描与定期外链审计。
- 检测侧增强：用无头浏览器渲染而非静态 HTML、用计算样式而非 inline style、对动态 DOM 变化（MutationObserver/渲染后快照）多次采样。
- 对抗 cloaking：用多种 UA/IP/Referer 抓取比对响应差异；限制单页资源与执行时间，防止恶意页面反制爬虫。
- 运营：对命中的隐藏链接固定证据（HTML/CSSOM JSON/截图/响应头），追溯注入入口（模板、上传、弱口令、第三方组件），清理后复扫并监控回归。
