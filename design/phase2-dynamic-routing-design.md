# Zoraxy 动态路由技术设计（第二阶段）

> **状态：设计稿 — 待确认后再编码。**
> 基于：Zoraxy 源码（`zoraxy/`，`imuslab.com/zoraxy` v3.3.5）+ TinyAuth 官方文档 + gopher-lua v1.1.2 研究。
> 配套：`design/phase2-test-plan.md`。
>
> **不破坏原版功能的保证**：动态路由仅作为 `Server.go` 中"静态 Host 未命中"之后的**兜底分支**注入；
> 静态精确/通配路径的代码与数据完全不变，未启用动态路由时行为与当前版本逐字节一致。

---

## 1. 完整架构图

### 1.1 两面架构（沿用 Zoraxy 原有结构）

```
┌────────────────────────────── 管理面 :8000 ──────────────────────────────┐
│  main.go: entryMux → csrfMiddleware → webminPanelMux                     │
│    ├─ "/"            → router.FSHandler → 嵌入 web 资源 + {{.csrfToken}} │
│    ├─ "/api/*"       → auth.RouterDef（Session 鉴权 + CSRF）             │
│    │     └─ RegisterDynamicRouteAPIs(authRouter)   ← 新增（仅此一处）    │
│    └─ "/plugin/*"    → PluginAuthMiddleware（Bearer API Key）            │
│                                                                           │
│  web/index.html → <div id="dynroute" target="dynroute.html">             │
│  web/components/dynroute.html（Semantic UI tab，textarea，无 npm）       │
└───────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────── 数据面 :443 ───────────────────────────────┐
│  reverseproxy.go: ReverseProxyInit()                                     │
│    → dynamicproxy.NewDynamicProxy(RouterOption{ HostResolver: dynroute })│
│    → 加载 conf/proxy/*.config（静态 ProxyEndpoint → sync.Map）           │
│    → StartProxyService()                                                  │
│                                                                           │
│  dynamicproxy.Server.ServeHTTP  (mod/dynamicproxy/Server.go:33-174)       │
│    ① GetMatchingRoutingRule  (ACME / Cloudflare)                          │
│    ② RedirectRuleTable                                                    │
│    ③ GetProxyEndpointFromHostname(domainOnly)                             │
│         exact(sync.Map) → wildcard(filepath.Match + 特异性排序)           │
│         ├─ 命中且启用 → 原有链路（完全不变）                              │
│         └─ 未命中/禁用 → ★ HostResolver.Resolve(host, r)  ← 注入点        │
│    ④ default/root                                                         │
└───────────────────────────────────────────────────────────────────────────┘
```

### 1.2 单个动态请求的完整管线（pre-dial gate）

```
HTTP Request (不可信)
   │
   ▼
[Go] Host Resolver        ← 语法校验(≤253,[a-z0-9.-]) + 4 级优先级匹配
   │                        只在前两级(静态)未命中时进入
   ▼
[Go] RuleCache            ← ruleID+version → *CompiledScript（启动预编译）
   ▼
[Lua VM] ScriptEngine     ← 每请求独立 LState（sync.Pool）+ context 超时 + 沙箱
   │                        只返回 {upstream, scheme, auth}
   ▼
[Go] Security Validator   ← IP/端口/网段/scheme 白名单；拒绝公网/IPv6(默认)
   │
   ▼
[Go] AuthProvider         ← TinyAuth（若该规则需要认证）；默认 Fail Closed
   │                        若不需要认证：管理员 AllowNoAuth 白名单二次确认
   ▼
[Go] ReverseProxy         ← 共享 Transport（单例，非每 Host 实例）
   │                        DialContext 中再次校验 IP（防 DNS Rebinding）
   ▼
Upstream
```

### 1.3 TinyAuth 子流程

```
动态请求 → 剥离客户端身份头 → GET http://tinyauth:3000/api/auth/traefik
   headers: X-Forwarded-Host / -Proto / -Uri（Go 强制生成）
            User-Agent / Cookie / Authorization / Accept / X-Requested-With
   ├─ 200 → 复制 Remote-User/-Email/-Name/-Groups/-Sub → 上游
   │         复制 Set-Cookie / WWW-Authenticate → 客户端
   └─ 401/403/302/500/超时/错误 → Fail Closed（不建立上游连接）
```

---

## 2. 模块依赖关系

### 2.1 新增包

```
src/mod/dynamicproxy/            （现有，仅新增一个接口字段 + 一处调用）
  └─ dynroute/                   （新增，实现 HostResolver；import 父包取 ProxyEndpoint 类型）
       ├─ types.go              数据结构 / 配置结构
       ├─ resolver.go           匹配优先级 + 配置内存态
       ├─ luaengine.go          沙箱、VM 池、编译缓存、语法检查、测试、版本
       ├─ validator.go          pre-dial 安全校验
       ├─ auth.go               AuthProvider 接口 + TinyAuth 实现
       ├─ cache.go              Host 缓存（ttlcache）+ Transport 单例
       ├─ api.go                管理 API 注册（RegisterDynamicRouteAPIs）
       └─ default.lua           内置默认脚本（Go embed）
```

### 2.2 依赖方向（无环）

```
package main (reverseproxy.go, api.go)
   ├── imports dynamicproxy        （现有）
   ├── imports dynroute            （新增：构造引擎，注入 Router.SetHostResolver）
   └── imports auth                （现有：把 RegisterDynamicRouteAPIs 挂到 authRouter）

dynamicproxy  ──defines──>  HostResolver interface + Resolution
dynamicproxy  ──calls────>  HostResolver.Resolve()   （仅静态未命中时）

dynroute ──imports──> dynamicproxy (ProxyEndpoint 类型)
dynroute ──imports──> ttlcache/v3, gopher-lua, netutils(ipmatch), config(路径)
dynroute ──NO import──> plugins / database / webserv
```

- **关键点**：`dynamicproxy` 不 import `dynroute`（只依赖接口），由 `main` 层装配，避免循环依赖。
- 不影响现有 `Register*APIs` 分组与 `/plugin` 权限模型。
- **不新增任何常驻服务、数据库或前端框架**。

---

## 3. 数据结构

```go
// ===== 配置（conf/dynroute.json，启动时一次加载，管理 API 保存后更新内存）=====
type Config struct {
    Enabled     bool          `json:"enabled"`
    Rules       []*Rule       `json:"rules"`
    Auth        AuthConfig    `json:"auth"`
    MaxHostLen  int           `json:"maxHostLen"`  // 默认 253
    LuaTimeoutMs int          `json:"luaTimeoutMs"` // 默认 20
    HostCacheTTL int          `json:"hostCacheTTL"` // 秒，默认 60
}

type Rule struct {
    ID          string       `json:"id"`          // uuid
    Name        string       `json:"name"`
    Enabled     bool         `json:"enabled"`
    Priority    int          `json:"priority"`    // 小者优先
    MatchType   MatchType    `json:"matchType"`   // exact | wildcard | regex | lua
    Pattern     string       `json:"pattern"`     // host 匹配模式（lua 类型时忽略）
    Versions    []*ScriptVersion `json:"versions"`
    ActiveVersion int        `json:"activeVersion"`
    AllowNoAuth bool         `json:"allowNoAuth"` // 仅此字段可开启 auth=false，且需 Host 命中 AdminNoAuthHosts
    UpdatedAt   int64        `json:"updatedAt"`
}

type ScriptVersion struct {
    Version   int    `json:"version"`
    Source    string `json:"source"`
    Checksum  string `json:"checksum"` // sha256
    Note      string `json:"note"`
    CreatedAt int64  `json:"createdAt"`
}

type MatchType string
const (
    MatchExact    MatchType = "exact"
    MatchWildcard MatchType = "wildcard"
    MatchRegex    MatchType = "regex"
    MatchLua      MatchType = "lua" // 由脚本自身判断是否匹配（返回 nil 表示不匹配）
)

type AuthConfig struct {
    Enabled        bool     `json:"enabled"`
    Endpoint       string   `json:"endpoint"`      // http://tinyauth:3000/api/auth/traefik
    TimeoutMs      int      `json:"timeoutMs"`     // 默认 5000
    TrustedHeaders []string `json:"trustedHeaders"` // Remote-User/Email/Name/Groups/Sub
    AdminNoAuthHosts []string `json:"adminNoAuthHosts"` // 仅管理员可配；auth=false 的硬约束
}

// ===== 运行时（不持久化）=====
type CompiledScript struct {
    Proto    *lua.FunctionProto // 只读，跨 LState 安全共享
    Version  int
    Checksum string
}

type ResolvedRoute struct {
    Upstream   string // "ip:port" 字面量，禁止域名
    Scheme     string // "http" | "https"
    AuthRequired bool
    RuleID     string
    Version    int
    MatchedBy  MatchType
}

type AuthResult struct {
    Allowed  bool
    Identity map[string]string // 仅 TinyAuth 响应中的白名单头
    Redirect string            // X-Tinyauth-Location
    Status   int
}

// dynamicproxy 侧新增的挂钩接口（在 dynamicproxy 包内定义）
type HostResolver interface {
    Resolve(host string, r *http.Request) (*Resolution, bool)
}
type Resolution struct {
    Endpoint *ProxyEndpoint // 瞬态，不注册进 sync.Map、不落盘
}
```

**字段约束**
- `upstream` 必须是 `IP:port` 字面量（不接受域名），杜绝 DNS Rebinding。
- `scheme` 仅 `http`/`https`。
- `auth=false` 仅在 `Rule.AllowNoAuth == true` **且** Host 命中 `AuthConfig.AdminNoAuthHosts` 时生效；不可由请求参数或 Lua 返回值单独决定。
- 配置加载：`GetDefaultProxyEndpoint()` 同款"缺省字段继承默认值"模式；保存用临时文件 + rename 原子写。

---

## 4. API 设计

全部经 `authRouter.HandleFunc` 注册（Session 鉴权 + 外层 CSRF），前端用 `$.cjax` 调用。

| 方法 | 路径 | 说明 | 请求体 / 响应 |
|---|---|---|---|
| GET | `/api/dynroute/config` | 读取配置（含规则摘要、认证配置） | → `Config`（脚本源可不含） |
| PUT | `/api/dynroute/config` | 修改全局开关/超时/TTL/AdminNoAuthHosts | → ok |
| POST | `/api/dynroute/rule` | 新增规则 | `{name,matchType,pattern,priority,enabled,allowNoAuth}` → `{id}` |
| PUT | `/api/dynroute/rule/{id}` | 修改规则元信息 | 同上 → ok |
| DELETE | `/api/dynroute/rule/{id}` | 删除规则 | → ok |
| POST | `/api/dynroute/rule/{id}/toggle` | 启用/停用 | `{enabled:bool}` → ok |
| POST | `/api/dynroute/rule/{id}/priority` | 调整优先级 | `{priority:int}` 或有序 ID 列表 → ok |
| POST | `/api/dynroute/rule/{id}/test` | **测试域名** | `{host:"192-168-100-2-8080.example.com"}` → `{upstream,scheme,auth,ruleID,version}`（不连接上游、不调 TinyAuth） |
| GET | `/api/dynroute/script/{id}` | 获取当前脚本 + 版本列表 | → `{source,activeVersion,versions[]}` |
| PUT | `/api/dynroute/script/{id}` | 保存新版本（自动语法检查） | `{source,note}` → `{version}`；语法错误 400 |
| POST | `/api/dynroute/script/{id}/check` | 仅语法检查 | `{source}` → `{ok,errors[]}` |
| POST | `/api/dynroute/script/{id}/test` | 用指定源码测试 | `{source,host}` → 解析结果（隔离 State） |
| POST | `/api/dynroute/script/{id}/rollback` | 快速回滚 | `{version:int}` → ok（失效该规则编译缓存） |
| POST | `/api/dynroute/script/{id}/default` | 恢复默认脚本 | → ok |
| GET | `/api/dynroute/auth` | 读 TinyAuth 配置 | → `AuthConfig`（脱敏） |
| PUT | `/api/dynroute/auth` | 写 TinyAuth 配置 | `{endpoint,timeoutMs,enabled,trustedHeaders}` → ok |
| POST | `/api/dynroute/auth/test` | 连通性测试（用测试 Host 调 TinyAuth） | `{host}` → `{reachable,status}` |
| GET | `/api/dynroute/cache/stats` | 缓存命中率只读指标 | → `{hostHits,hostMisses,ruleHits,ruleMisses}` |

- 所有写操作后立即 `Invalidate(ruleID)` + 原子保存配置；**不重启代理**。
- 不暴露 `/plugin` 变体（遵循 `plugin_api.go:15-17` 注释：UI 功能放 `api.go`）。
- 错误统一 `{error:"..."}`，HTTP 400/403/500。

---

## 5. 路由匹配流程

### 5.1 四级优先级（严格）

```
1. 原有精确 Host 路由      —— router.ProxyEndpoints.Load(lower(host))   [不改动]
2. 原有通配符 Host 路由    —— ProxyEndpoints.Range + filepath.Match     [不改动]
       └ 多个命中：长匹配优先 → 通配符少者优先 → 字典序             [不改动]
3. 新增动态 Host 路由      —— dynroute.Resolve(host, r)                [仅在 1、2 未命中/禁用时]
4. 默认路由 / 拒绝          —— handleAccessRouting("default") + root   [不改动]
```

**硬约束**：步骤 1/2 命中且 `!Disabled` 时**立即返回**，绝不进入步骤 3；动态规则不得改写任何静态 `ProxyEndpoint`，也不得把它加入 `sync.Map`。
（源码依据：`mod/dynamicproxy/proxyRequestHandler.go:37-113`、`Server.go:60-66,149-174`。）

### 5.2 注入方式（最小改动）

`Server.go:65-66` 当前逻辑：

```go
sep := h.Parent.GetProxyEndpointFromHostname(domainOnly)
if sep != nil && !sep.Disabled {
    // ... 原有 host routing pipeline ...
}
```

改为：

```go
sep := h.Parent.GetProxyEndpointFromHostname(domainOnly)
if sep != nil && !sep.Disabled {
    // ... 原有 host routing pipeline（一字不改）...
    return
}
if h.Parent.HostResolver != nil {
    if res, ok := h.Parent.HostResolver.Resolve(domainOnly, r); ok {
        // 校验 → 认证 → 共享 Transport 转发；失败即返回错误，不落到 default
        handleDynamicRoute(w, r, res)
        return
    }
}
// 原有 default/root 逻辑不变
```

- 将 `Server.go:69-146` 的中间件链抽成 `handleProxyEndpoint(w, r, sep)`，静态与动态共用，保证动态请求也经过 access / exploit / rate-limit / CAPTCHA / auth（源码依据：`Server.go:66-146`）。
- 动态请求的 `ProxyEndpoint` 为**瞬态对象**（`GetDefaultProxyEndpoint()` 填充 + 设置动态 origin），不注册、不落盘。
- WebSocket：`isWebSocketRequest`（`typedef.go:392-402`）在 `hostWebSocketRequest` 中判定；认证发生在 upgrade 之前（沿用现有顺序），动态路径同样先认证再 upgrade。

---

## 6. Lua 执行流程

### 6.1 结论：gopher-lua 是否满足要求

| 要求 | gopher-lua 支持情况 | 设计对策 |
|---|---|---|
| 脚本启动预加载 | ✅ `parse.Parse` + `lua.Compile` → `*FunctionProto`，只读、跨 State 安全 | 启动时编译全部启用规则；语法错误 = 加载失败并禁用该规则 |
| 执行隔离 | ⚠️ `LState` **非 goroutine-safe**；`_G`/栈/调用帧共享 | **每请求独立 LState**（`sync.Pool`），绝不共享 |
| 请求间无污染 | ⚠️ 复用 State 会残留全局 | `SkipOpenLibs` + `SetFEnv` 干净 env；出错 State 丢弃不回池 |
| 异常不影响代理 | ✅ `PCall`/`CallByParam{Protect:true}` 捕获 | 外层 Go `recover()`；失败 fail-closed |
| 语法检查 | ✅ 编译期检查 | 保存时解析编译，失败拒绝（400） |
| 脚本测试 | —（自建） | 管理 API 在隔离 State 中用测试 Host 执行，返回解析结果 |
| 版本管理 / 快速回滚 | —（自建） | `ScriptVersions` 不可变 + `ActiveVersion`；回滚 = 切版本 + 失效编译缓存 |
| 资源限制（超时） | ⚠️ `SetContext(ctx)` **每条 VM 指令**检查，但长耗时 Go 内建函数不检查（issue #521、#559） | 禁用/包裹危险标准库、输入长度限制、输出大小限制；仅作 best-effort |
| 内存限制 | ❌ `SetMx()` 监控**进程级**内存并 `os.Exit(3)`，会杀死代理 | **禁止 `SetMx`**；改用输入/输出上限 + 沙箱裁剪 + 超时 |
| 指令计数 hook | ❌ 不支持 debug hooks | 不依赖；靠上述多层限制 |

**判定**：gopher-lua **满足**"管理员受控脚本 + 执行隔离 + 资源限制"的工程需求，但**不是**对抗任意恶意租户代码的硬边界。脚本来源限定为管理员，见第 8 节残余风险。

### 6.2 执行管线

```
请求 → Resolver 命中 (ruleID, version)
  → RuleCache: ruleID → *CompiledScript{Proto,Checksum,Version}
       miss → 读内存配置源码 → parse.Parse → lua.Compile → 写缓存（单次编译）
  → VM Pool Get():
       lua.NewState(Options{SkipOpenLibs:true, CallStackSize:64, RegistrySize:256,
                            MinimizeStackMemory:true})
       注入白名单函数 + 干净 env (SetFEnv)
       L.SetContext(ctx deadline)
  → L.NewFunctionFromProto(proto); L.Push(fn); CallByParam{Protect:true}
  → 返回 table → 严格转换 ResolvedRoute（白名单字段、类型、长度校验）
  → State 归还：RemoveContext + 重置 env；出错则 Close 丢弃
  → Security Validator → AuthProvider → 共享 Transport
```

### 6.3 沙箱白名单

- `SkipOpenLibs:true`，**不调用 `OpenLibs()`**；只手工注入最小函数集。
- 删除危险全局：`loadstring`, `loadfile`, `dofile`, `load`, `require`, `module`, `getfenv`, `setfenv`, `collectgarbage`, `newproxy`。
- **不打开** `os`（execute/exit/remove/getenv…）、`io`（open/popen…）、`debug`（getupvalue/setupvalue…）。
- **不裸开原生 `string` 库**（`string.rep` 无上限；`find/match/gmatch/gsub` 单次 Go 调用可能指数回溯/二次拷贝）。改由 Go 侧暴露窄函数到 `zoraxy` 模块：`decodeHost(host)`、`contains(s,sub)`、`replace(s,from,to)`，每个强制长度上限。
- 输入：Host 进入 Lua 前已限制 ≤253 字节、`[A-Za-z0-9.-]`。
- 输出：仅允许 `upstream`, `scheme`, `auth`；类型/长度强校验；`auth=true` 仅表达意图，最终由管理员配置决定。
- context deadline（默认 20ms，可配）+ `Protect:true` + Go `recover()` 三层兜底。

### 6.4 VM 池并发安全评估

- 绝不共享一个 VM（官方明确 `LState` 非 goroutine-safe）。
- `sync.Pool`：`New` 中完成全部沙箱配置；`Put` 前 `RemoveContext()` + 重置 env；**出错 State 直接 `Close()` 不回池**。
- `*FunctionProto` 只读且跨 State 安全，单独缓存在规则缓存中。
- 池上限受并发约束（如 `2*GOMAXPROCS` 起步，可配），禁止在 goroutine 间传递 table/function/userdata。

### 6.5 版本管理与回滚

- 保存新脚本 = 追加 `ScriptVersion`（含 sha256）并切换 `ActiveVersion`。
- 回滚 = `ActiveVersion` 指向旧版本 → `Invalidate(ruleID)` → 下次请求重新加载旧版本，毫秒级生效，无需重启。
- 版本上限（如 20），超出淘汰最旧，保留内置默认版本。
- "恢复默认" = 切换到内置默认脚本版本（Go embed）。

### 6.6 默认脚本（示例 A–D 全覆盖）

```lua
-- zoraxy.decodeHost(host) → {octets={...}, ok=bool}；由 Go 实现并带长度上限
local p = zoraxy.decodeHost(host)          -- host 由 Go 注入
if not p.ok then return nil end            -- 不匹配 → 落到默认/拒绝

local ip, port, scheme, auth
if p.ip then                              -- 192-168-100-2-8080.example.com
    ip, port, scheme = p.ip, p.port, p.scheme
else                                      -- 8080.example.com → 默认 IP
    ip, port, scheme = "192.168.100.1", p.port, "http"
end
if p.suffix == "s" then scheme = "https" end -- 192-168-100-2-8443-s.example.com
if p.host == "public.example.com" then
    ip, port, scheme, auth = "192.168.100.5", "8080", "http", false
else
    auth = true                           -- auth=false 仍受管理员 AdminNoAuthHosts 约束
end
return { upstream = ip .. ":" .. port, scheme = scheme, auth = auth }
```

> `public.example.com` 的 `auth=false` 只有在规则 `AllowNoAuth=true` 且 Host 在 `AdminNoAuthHosts` 中时才真正跳过认证；否则强制认证。

---

## 7. TinyAuth 认证流程

### 7.1 真实 API 事实（官方文档 / 源码，2026-12-03）

- **稳定端点**：`GET http://<tinyauth>:3000/api/auth/traefik`（Zoraxy 用 traefik 风格；不存在 `/api/auth/http`；`/api/auth/zoraxy` 未实现会返回 400）。
- **必需请求头（非空）**：`X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-Uri`。
  - `X-Forwarded-Host` 决定应用 ACL；与 Proto/Uri 组成 `redirect_uri`。
  - TinyAuth **不读** `X-Forwarded-Method`（方法取子请求自身）。
  - 为完整登录流程转发：`User-Agent`（浏览器探测决定 302 vs 401）、`Cookie`、`Authorization`、`Accept`、`X-Requested-With`、`Proxy-Authorization`。
- **成功**：`200` + `{"status":200,"message":"Authenticated"}` + 身份头 `Remote-User`, `Remote-Email`, `Remote-Name`, `Remote-Groups`, `Remote-Sub`, `Authorization`；**不返回 `X-Forwarded-User`**。
- **失败**：`401`（非浏览器未认证）、`403`（ACL）、`302`（浏览器跳登录）、`500`（内部错误）；`X-Tinyauth-Location` 带跳转地址；403/500 无身份头。
- **Zoraxy issue #725 已验证配置**：用内部地址 `http://tinyauth:3000/api/auth/traefik`（**不能用公网 URL**）；复制响应头 `Remote-User, Remote-Groups, Remote-Name, Remote-Email`；复制响应客户端头 `Set-Cookie, WWW-Authenticate`；请求头 `Accept, X-Requested-With, Cookie, Authorization, Proxy-Authorization`。

### 7.2 接口与实现

```go
type AuthProvider interface {
    Authorize(ctx context.Context, req *http.Request, host string) (*AuthResult, error)
}
type TinyAuthProvider struct {
    Endpoint string
    Client   *http.Client   // 共享、复用连接池（与上游 Transport 分离）
    Timeout  time.Duration  // 默认 5s
    TrustedHeaders []string
}
```

### 7.3 流程（Fail Closed）

```
1. Resolver 得到 ResolvedRoute（含 auth 意图）
2. auth=false 时：仅当 Rule.AllowNoAuth && host ∈ AdminNoAuthHosts 才跳过；否则必须认证
3. 构造子请求（不转发 Body）：
     GET Endpoint
     X-Forwarded-Host  = 原始 Host（Go 强制覆盖，忽略客户端值）
     X-Forwarded-Proto = 入站 TLS 状态决定（http/https），忽略客户端值
     X-Forwarded-Uri   = req.URL.RequestURI()，忽略客户端值
     Host/User-Agent/Cookie/Authorization/Accept 白名单转发
4. 共享 http.Client + context deadline 发起；连接池复用
5. 200 → Allowed=true；仅复制 TinyAuth 响应的 Remote-* 白名单头到上游请求；
          Set-Cookie / WWW-Authenticate 复制回客户端响应
   其他任何结果（401/403/302/500/超时/网络错误）→ Allowed=false，返回相应状态，**绝不转发上游**
6. 发往上游前剥离客户端伪造头（Remote-*, X-Forwarded-User, X-Forwarded-Host/-Proto/-Uri）
7. WebSocket：认证在 upgrade 之前完成；升级后不逐帧鉴权（记录限制）
```

- 默认 Fail Closed；不缓存认证结果、不缓存用户级授权结果。
- 与现有 `handleAuthProviderRouting`（`mod/dynamicproxy/authProviders.go:35-71`）对齐：新增 `AuthMethodTinyAuth` 枚举与分支，使静态/动态端点都可复用；静态路径行为不变。
- 允许客户端身份头伪造的防护见第 8 节。

---

## 8. 安全边界

### 8.1 信任模型

| 组件 | 信任级别 | 说明 |
|---|---|---|
| 静态 Host / 路由规则 | 高 | 本地配置，管理员可控 |
| 管理员 Lua 脚本 | 中高 | 受控来源，仍需沙箱防误操作/注入 |
| 客户端请求（Host/Header/Cookie/URI/Body） | **不可信** | 默认全部恶意处理 |
| TinyAuth 响应 | 中 | 仅内网可达；只采信白名单头 |
| Lua 返回的 upstream/scheme | 低 | 必须经 Go Validator 白名单校验后使用 |

### 8.2 硬性边界（全部在 dial 之前）

1. Host 语法（≤253、标签≤63、`[A-Za-z0-9.-]`）→ Resolver 入口。
2. 优先级：精确静态 → 通配静态 → 动态 → 默认/拒绝；静态命中后动态不得覆盖。
3. Lua 返回结构白名单校验（字段/类型/长度）。
4. upstream 必须是 `IP:port` 字面量：`net.ParseIP` 成功、端口 1–65535、IP ∈ 管理员 `AllowedSubnets`；默认拒绝公网与 IPv6。
5. scheme ∈ {http, https}。
6. 需要认证时 TinyAuth 必须通过；失败即拒绝。
7. `DialContext` 中再次校验 IP（优先直接拨字面 IP，不做 DNS 解析）→ 防 DNS Rebinding。

拒绝时返回 400/403/502/503，**上游连接计数必须为 0**（测试计划断言）。

### 8.3 gopher-lua 残余风险与缓解

- 上游未修复：#521（重型 Go 内建函数不响应 context）、#559（pattern 回溯 / gsub 二次拷贝）。
- 缓解：不裸开 `string` 库；Go 侧窄函数 + 长度上限；输入/输出大小限制；context deadline + `Protect:true`；Go `recover()`；**禁用 `SetMx`**（会 `os.Exit(3)`）。
- **明确声明**：gopher-lua 是协作式沙箱，非进程级隔离；本设计不承接"任意第三方上传脚本"的威胁模型。若未来需要，须改为进程/容器隔离 + cgroup（与"禁止新增常驻微服务"冲突，故不在范围）。

### 8.4 不缓存的内容

- 认证结果、用户相关动态授权结果、客户端身份头。

---

## 9. 配置更新与缓存失效

- **三级缓存**：
  1. Host → Upstream：`ttlcache/v3`（项目已用，OAuth2 有先例），TTL 可配，key 为规范化 Host（小写、去尾点）。
  2. 规则 ID(+版本) → `*CompiledScript`：版本变更/`Invalidate(ruleID)` 时失效，杜绝每请求编译。
  3. HTTP Transport：**单例共享**。复用 `dpcore.newBaseTransport` 的同款配置（连接池、MaxIdleConns 等），启动时创建一次，**不为每个动态 Host 创建独立 Transport/Proxy 实例**；静态 upstream 的既有 Transport 完全不动。
- 配置无文件 watcher（源码确认）：管理 API 写操作 = 改内存 → 原子保存 → `Invalidate()`；不重启、不每请求读盘。
- 用 per-key 互斥 / `singleflight` 防缓存击穿；缓存 entry 含版本，避免旧版本污染。

---

## 10. 实施顺序（确认后执行）

1. 数据结构 + 配置加载（含版本、默认脚本、`HostResolver` 接口）。
2. Lua 引擎（沙箱、池、编译缓存、语法检查、测试、版本/回滚）。
3. Resolver 与四级优先级（静态路径零改动）。
4. Security Validator（pre-dial gate）。
5. TinyAuth Provider（新增 `AuthMethodTinyAuth`）。
6. 管理 API + 前端 `dynroute.html`（四 Tab，textarea 编辑器）。
7. 测试（安全矩阵 + 资源对比 + 原版回归）。
8. 验收：确认原版功能未破坏。

---

## 11. 实施状态（已完成）

分支：`feat/dynamic-routing`（工作区 `zoraxy/`，未合并到 main）。

**新增文件**
- `src/mod/dynroute/`：`types.go`, `default_script.go`, `luaengine.go`, `validator.go`, `auth.go`, `proxy.go`, `resolver.go`, `api.go`
- `src/mod/dynroute/*_test.go`：单元测试 + 集成测试
- `src/mod/dynamicproxy/hostresolver.go` + `hostresolver_test.go`
- `src/web/components/dynroute.html`（四 Tab，textarea 编辑器，无 npm）

**修改文件**
- `src/mod/dynamicproxy/Server.go`：仅新增"静态未命中 → HostResolver"兜底分支
- `src/mod/dynamicproxy/typedef.go`：`Router.HostResolver` 字段
- `src/reverseproxy.go`：构造 `dynroute.Engine` 并注入 hook
- `src/api.go`：注册 `/api/dynroute/*` 管理端点
- `src/web/index.html`：菜单项 + 内容容器
- `src/go.mod` / `go.sum`：新增 `github.com/yuin/gopher-lua v1.1.2`

**验证**
- `go build ./...` ✅
- `go test ./mod/dynroute/ ./mod/dynamicproxy/` ✅（11 + 1 个测试函数）
- `go vet ./mod/dynroute/` ✅
- 测试覆盖：示例 A–D、恶意 Host、网段/IPv6/域名拒绝、Lua 死循环中断、沙箱无危险库、请求间状态隔离、语法检查、版本回滚、TinyAuth Fail Closed 与身份头剥离、WebSocket 升级前认证、静态优先于动态。

### 与设计的两处实现偏差（更安全/更简单）

1. **默认关闭**：`Config.Enabled=false`。全新安装与未配置时行为与原版完全一致；管理员需在 Dynamic Routing → Overview 显式启用。
2. **转发实现**：未使用"瞬态 `ProxyEndpoint`"方案，改为单个共享 `httputil.ReverseProxy` + 单个共享 `http.Transport`（按 `dpcore.newBaseTransport` 同款参数），目标地址经 request context 逐请求传入。这同样满足"不为每个动态 Host 创建代理实例/连接池"，且改动面更小；静态 upstream 的既有 Transport 完全未动。
3. **缓存**：Host 缓存使用项目已有的 `ttlcache/v3`，并按其 API 用 `go cache.Start()`（该调用会阻塞）。

### 已确认未破坏原版功能

- 静态精确/通配 Host 的查找与处理代码零改动。
- `chooseDynamicHandler()` 保证启用静态路由时**根本不调用**动态解析器（有单元测试断言调用计数为 0）。
- 动态路由默认关闭；未启用时 `HostResolver` 为 nil，`ServeHTTP` 走原有 default/root 分支。

---

## 附录 A：研究来源

- Zoraxy 源码：`src/mod/dynamicproxy/Server.go:16-174`、`proxyRequestHandler.go:37-113`、`typedef.go:267-336`、`authProviders.go:35-71`、`dpcore/dpcore.go:288-319`、`config.go:110-126`、`api.go:397-443`、`web/index.html`、`web/components/access.html`
- TinyAuth：`tinyauth.app/docs/getting-started/`、`.../guides/access-controls/`、`.../reference/headers/`、`github.com/tinyauthapp/tinyauth/internal/controller/proxy_controller.go`、Zoraxy issue #725
- gopher-lua v1.1.2：`pkg.go.dev/github.com/yuin/gopher-lua@v1.1.2`、issues #521 / #559
