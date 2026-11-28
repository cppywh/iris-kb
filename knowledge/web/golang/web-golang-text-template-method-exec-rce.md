---
id: web-golang-text-template-method-exec-rce
title: Go text/template 拼接注入后 {{.Method "cmd"}} 反射调用结构体 exec 方法命令执行
type: scenario
domain: web
path: web/golang
technique: go-text-template-method-reflect-exec-rce
aliases:
- Go SSTI 方法调用 RCE
- '{{.Secret "whoami"}}'
- text/template 调用结构体方法执行命令
- Go 模板注入命令执行
- fmt.Sprintf 拼接模板
- Go SSTI 结构体字段泄露
- text/template XSS
tags:
- golang
- go-template
- text-template
- ssti
- template-injection
- rce
- method-call
- command-execution
- xss
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-13'
updated: '2026-11-13'
verification:
  verified_by: verifier-V704
  verified_at: '2026-11-13T22:20:29+08:00'
  notes: 已对照原文与图01-05核对：POST name={{.Passwd}} 回显 123456、{{.}} 回显 {1 admin 123456}、{{.Secret "whoami"}} 回显 ic4-f1ame\86188、{{print "<script>alert(/xss/)</script>"}} 弹窗、修复版 {{.arg}} 使 {{.Passwd}} 原样输出，均与卡一致；text/template 无自定义函数、靠渲染对象导出方法调用的机制与原文一致。修正：利用步骤 3 把费解的『strings.Title 开头的方法名』改为『Go 中首字母大写、即导出的方法』。dedup 仅 self/related（FuncMap、Curl、echo.Context、Ollama 等卡入口/方法 gadget 不同），无 dup-scan pair。原文未显式标注受影响版本，未设置。未复跑。
---

## 一句话结论

Go Web 应用若用 `fmt.Sprintf`/字符串拼接把用户输入拼进模板源码再交给 `text/template` 的 `template.Parse`，则用户输入中的 `{{ }}` 会被当作模板语法执行：`{{.Field}}` 可读取渲染数据对象上的导出字段（如密码），`{{.Method "arg"}}` 会反射调用渲染对象上的导出方法——当数据对象恰好带有一个把字符串参数交给 `exec.Command` 的方法时，`{{.Secret "whoami"}}` 即可直接命令执行；因为用的是 `text/template`，`{{print "<script>..."}}` 还会原样输出造成 XSS。

## 原理

- **SSTI 的成因是“拼进模板源”而非“作为数据”**：漏洞代码先用 `arg := strings.Join(r.PostForm["name"], "")` 取用户输入，然后 `tpl1 := fmt.Sprintf("<h1>Hi, " + arg + "</h1> Your name is " + arg + "!")`，再 `template.New("login").Parse(tpl1)` 并 `Execute(w, user)`。用户输入在 `Parse` 之前就进入了模板源码，因此 `{{ }}` 在解析阶段被当作动作执行；正确做法是模板固定、用户输入通过 `Execute` 的数据传入（`{{.arg}}`）。
- **`text/template` 与 `html/template` 的区别**：`text/template` 不做任何上下文转义，输出即原文；`html/template` 会对 HTML/CSS/JS/URI 上下文自动转义（例如把 `<script>` 变成 `&lt;script&gt;`），但它同样会执行 `{{ }}` 动作与方法调用，所以换用 `html/template` 只能挡 XSS，不能修复 SSTI。两者默认都允许调用渲染数据上的导出方法。
- **字段泄露**：`Execute(w, user)` 传入的是 `&User{Id, Name, Passwd}` 结构体，模板里 `{{.Passwd}}` 直接输出密码字段（案例返回 `Hi, 123456`），`{{.}}` 把整个结构体按默认格式打印（`{1 admin 123456}`），等于枚举可读字段。
- **方法调用即能力面**：`text/template` 对 `{{.F "x"}}` 的语义是反射调用数据对象上的导出方法 `F`，参数按签名转换。案例中 `User` 定义了：
  ```go
  func (u User) Secret(test string) string {
      out, _ := exec.Command(test).CombinedOutput()
      return string(out)
  }
  ```
  因此 `{{.Secret "whoami"}}` 会执行 `whoami` 并把输出渲染进响应；同理，任何包装了 `os/exec`、文件读写、HTTP 请求的导出方法都可被模板直接调用。模板可控 ≈ 可调用渲染对象暴露的全部导出方法。
- **XSS**：`text/template` 下 `{{print "<script>alert(/xss/)</script>"}}` 或直接 `{{"<script>..."}}` 会把脚本原样写入响应，浏览器执行；`html/template` 的自动转义才会把它变成实体。
- **为什么成立**：模板引擎本身没有沙箱，`{{ }}` 的求值发生在服务端；过滤用户输入中的 `{{`/`}}` 只是黑名单，拼接进模板源的产品逻辑才是根因。

## 触发条件

- 用户可控字符串在 `template.Parse`/`template.New(...).Parse` **之前**被拼接进模板源码（`fmt.Sprintf`、`+`、`strings.Replace`、`strings.Join` 等）。
- 使用 `text/template`（或 `html/template`，方法调用仍有效），且未使用受限/沙箱化模板。
- `Execute` 传入的渲染数据对象带有可被滥用的导出字段或方法（字段含敏感信息；方法包装 `exec.Command`、文件读写、网络请求等）。
- 攻击者能控制进入模板的输入（表单、Header、路径、文件内容等）。

## 利用步骤

1. 找到把用户输入拼进模板源的入口，提交 `{{.}}` 观察是否被解析并回显渲染数据（案例返回 `{1 admin 123456}`）。
2. 用 `{{.FieldName}}` 逐个读取导出字段；不知道字段名时可先 `{{.}}` 枚举，或结合源码审计。
3. 审计渲染数据的类型定义，寻找导出方法（Go 中首字母大写、即导出的方法才可被模板调用）；重点关注包装 `exec.Command`、`os.ReadFile`、`http.Get` 的方法。
4. 直接调用危险方法：如 `{{.Secret "whoami"}}`、`{{.Secret "cat /flag"}}`，观察命令输出是否回显。
5. 若输出被过滤，可结合 `{{print}}`、管道、变量赋值等模板语法拼接参数；XSS 场景直接提交 `{{print "<script>alert(1)</script>"}}`。
6. 修复验证：把用户输入改为 `Execute` 数据（`{{.arg}}`）后，同样 payload 应被当普通文本输出。

## PoC

漏洞代码（案例简化）：

```go
type User struct {
    Id     int
    Name   string
    Passwd string
}

func (u User) Secret(test string) string {
    out, _ := exec.Command(test).CombinedOutput()
    return string(out)
}

func StringTplExam(w http.ResponseWriter, r *http.Request) {
    user := &User{1, "admin", "123456"}
    r.ParseForm()
    arg := strings.Join(r.PostForm["name"], "")
    tpl1 := fmt.Sprintf(`<h1>Hi, ` + arg + `</h1> Your name is ` + arg + `!`)
    html, err := template.New("login").Parse(tpl1) // text/template
    html = template.Must(html, err)
    html.Execute(w, user)
}
```

```http
POST /login HTTP/1.1
Host: 127.0.0.1:8080
Content-Type: application/x-www-form-urlencoded

name={{.Passwd}}
```

```text
响应：Hi, 123456 / Your name is 123456!
（{{.}} 则回显 {1 admin 123456}）
```

```http
POST /login HTTP/1.1
Host: 127.0.0.1:8080
Content-Type: application/x-www-form-urlencoded

name={{.Secret "whoami"}}
```

```text
响应中回显命令执行结果（案例为 whoami 输出），即服务端命令执行。
```

## 变体与关联

- **变体（FuncMap 暴露 exec）**：没有危险方法但注册了 `exec` 等模板函数时，`{{exec "cmd"}}` 同样可执行；见 [[web-golang-go-template-funcmap-exec-b64decode-rce]]。
- **变体（跨类型方法链）**：渲染数据为 `echo.Context`、Helper 等对象时，可沿字段链调用文件系统/HTTP 客户端方法读文件或 SSRF；见 [[web-golang-go-template-echo-context-filesystem-read]]、[[web-golang-text-template-method-call-curl-gopher-ssrf-localfile]]。
- **变体（纯数据泄露）**：没有危险方法时，`{{.System}}`、`{{.Messages}}` 等字段读取仍可泄露敏感数据；见 [[web-golang-ollama-template-param-go-ssti-data-leak]]。
- **变体（html/template）**：`{{ }}` 仍会执行，但输出被上下文转义，XSS 失效、字段泄露与方法调用仍在；不能以“用了 html/template”判断无害。
- **边界**：用户输入作为 `Execute` 数据而非模板源、使用受限模板/沙箱、渲染数据无导出字段与方法时，本链不成立；只过滤 `{{` 属于黑名单，可被编码/拼接绕过，不建议作为修复。

## 检测与防御

- **检测**：审计 `template.Parse`/`template.New(...).Parse` 的实参是否含用户输入；关注 `fmt.Sprintf`/字符串拼接后再 Parse 的写法；请求中出现 `{{.}}`、`{{.Secret`、`{{print` 等模板动作；响应出现结构体默认格式或异常命令输出。
- **修复**：模板源码固定，用户输入通过 `Execute`/`ExecuteTemplate` 的数据对象传入（`{{.arg}}`），不要拼接进模板源；对模板数据使用 map/受限结构体，避免暴露敏感字段与危险方法。
- **加固**：优先使用 `html/template` 获得输出转义（但仍需修复 SSTI 本身）；不把可执行命令、文件系统、HTTP 客户端等能力挂在渲染数据上；模板输入做白名单而非 `{{` 黑名单。
