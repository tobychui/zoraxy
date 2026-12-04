# 第二阶段：动态路由 — 安全与资源测试计划（草案）

> 覆盖需求第七、八节。原则：**所有安全检查必须在建立上游连接之前完成**（pre-dial gate）。
>
> **实施状态**：1–14 的安全检查逻辑均已实现；1–8、10、12、13、14 已有自动化断言；
> 9、11、13 的 mock 服务集成测试见 `src/mod/dynroute/integration_test.go`。
> 第八节的资源对比基准尚未跑（需与未修改版本在同一机器做 A/B 压测）。

---

## 七、安全测试矩阵

| # | 场景 | 注入点 | 期望行为（拒绝/允许） | 检查所在阶段 | 断言要点 |
|---|---|---|---|---|---|
| 1 | 非法 IP | Host `999-1-1-1-80.example.com`、`1-2-3.example.com` | 拒绝 | Lua 输出后、Security Validator | `net.ParseIP` 失败 / 段数≠4 → deny，返回 400，无上游 dial |
| 2 | 非法端口 | `192-168-100-2-99999.example.com`、`… -0 …`、`… -abc …` | 拒绝 | Security Validator | 端口必须是 1–65535 整数；0 / 超范围 / 非数字 → deny |
| 3 | 超出允许网段 | `192-168-100-2-8080.example.com` 但管理员白名单仅 `10.0.0.0/8` | 拒绝 | Security Validator | 管理员配置 `AllowedSubnets` 强制校验；默认拒绝私网外的地址；记录审计日志 |
| 4 | IPv6 地址 | `2001-db8--1-8080.example.com` 等编码形式 | 默认拒绝（除非管理员显式启用 IPv6） | Host 解码 + Validator | 明确策略：默认禁用；启用时用 `net.ParseIP` + `ip.To4()==nil` 分支单独校验；不允许 zone id (`%`) |
| 5 | 恶意 Host | `foo'; DROP--.example.com`、含 `\x00`、换行、路径分隔符、NUL、非 ASCII | 拒绝 | Host Resolver（入口） | 严格域名字符集 `[a-z0-9.-]` + 长度限制 + 标签长度≤63；匹配不到任何规则 → 走默认/拒绝，不进入 Lua |
| 6 | 超长 Host | 总长 > 253、单标签 > 63 | 拒绝 | Host Resolver | 在解析前截断/拒绝；不交给 Lua；不写缓存 key |
| 7 | Lua 死循环 | 默认脚本被替换为 `while true do end` | 超时中断，返回 500/默认路由，代理可用 | Lua Engine | `L.SetContext(ctx)`（每指令检查）+ 请求级 deadline；验证超时后服务未卡死；见 gopher-lua 研究的已知限制 |
| 8 | Lua 脚本异常 | `error("boom")` / 访问 nil / 返回非 table | 捕获 panic，回退默认路由，记录日志 | Lua Engine | `pcall` 包裹；不允许 panic 穿透到 HTTP handler；结果结构校验失败即 fail-closed |
| 9 | TinyAuth 不可用 | 指向关闭端口 / 注入 5s 延迟 | **Fail Closed** → 503/502，不转发上游 | Auth Provider | 超时（建议 connect 2s / total 5s）触发；不能因 err==nil 放行；连接复用不影响超时语义 |
| 10 | 伪造身份请求头 | 客户端提交 `Remote-User: admin`、`X-Forwarded-User: admin`、`Authorization` 伪造 | 忽略并覆盖 | Security Validator | 入口先剥离所有受信任身份头；只采用 TinyAuth 响应头；`X-Forwarded-Host/-Proto/-Uri` 强制由 Go 生成，忽略客户端值 |
| 11 | 未授权公网 IP | `8-8-8-8-80.example.com`（白名单仅私网） | 拒绝 | Security Validator | 公网 IP 默认拒绝；仅管理员显式加入 `AllowedSubnets` 才允许 |
| 12 | DNS Rebinding | 脚本返回域名 `evil.example` → 解析到 `127.0.0.1`/私网，且 TTL 过期后重解析变化 | 拒绝 | Validator + 连接前二次校验 | 仅允许字面 IP（脚本返回 IP:port 字符串，不接受域名）；若允许域名，则解析后校验 IP、禁止重解析绕过；`DialContext` 里再次校验最终 IP |
| 13 | WebSocket 认证 | `GET /ws` 带 `Upgrade: websocket` | 升级前完成 TinyAuth；未授权不 hijack | Auth Provider → ReverseProxy | 认证在 `upgrade` 之前；身份头在升级请求中传递给上游；升级后长连接不再逐帧鉴权（记录该限制） |
| 14 | 静态/动态冲突 | 已有精确 Host `app.example.com`，同时动态规则可匹配同一 Host | 静态优先，动态不覆盖 | Host Resolver | 匹配顺序：精确静态 → 通配静态 → 动态 → 默认/拒绝；命中静态即停止，动态规则不得改写 `ProxyHost` |

### 测试执行要求

- 单元测试（Go `testing`）：覆盖 1–8、10、12、14，直接调用 Resolver / Validator / LuaEngine，断言"无上游 dial"。
- 集成测试（httptest + 本地 mock 上游 + mock TinyAuth）：覆盖 9、11、13，断言状态码、头传递、失败关闭。
- 每个拒绝用例必须断言：**mock 上游的连接计数器为 0**（证明安全检查在 dial 之前）。
- 恶意输入使用表驱动测试，含 NUL、超长、Unicode、CRLF 注入。

---

## 八、资源占用测试计划（与原版 Zoraxy 对比）

统一环境：相同 Go 版本、相同构建 flags、相同配置；预热后取 3 次中位数。TinyAuth mock 为本地进程，避免网络噪声。

| 指标 | 原版 Zoraxy | 动态路由关闭 | 动态路由开启 | 目标 |
|---|---|---|---|---|
| 空载内存 (RSS) | 基准 A | ≈A | A + Δ | Δ 尽量小；无新增常驻服务 |
| 100 动态 Host | — | — | 记录 | 解析缓存命中后内存平稳 |
| 1000 动态 Host | — | — | 记录 | 线性可控；无每 Host 独立 proxy 实例 |
| 并发请求 (如 500 QPS) | 基准 | ≈基准 | 延迟 P99 增幅 < 目标阈值 | 使用共享 Transport |
| Lua 开/关 CPU | — | 关 | 开 | 缓存命中率接近 100% 时 CPU 增量仅来自脚本执行 |
| 缓存命中率 | — | — | Host/规则/Transport 三级 | 命中率 > 99%（稳定 Host 集） |
| TinyAuth 开/关延迟 | 无 | 关 | 开启（本地 mock） | 增量 ≈ 一次本地 HTTP RTT；连接复用后无握手开销 |

### 反模式检查（必须避免）

- ❌ 每个动态 Host 创建独立 `http.Server` / `ReverseProxy` / Transport
- ❌ 每请求读配置文件
- ❌ 每请求重新编译 Lua（必须命中"规则 ID → 已编译脚本"缓存）
- ❌ 引入外部 Lua 微服务 / 新增数据库
- ❌ 引入大型前端框架

### 测试方法

- `go test -bench` + `pprof`：内存/CPU profile 对比。
- 缓存指标通过原子计数器暴露到 `/metrics`（或管理 API 只读端点），测试读取命中率。
- 长稳压测：1000 Host × 持续并发 10 分钟，观察 goroutine 数、内存增长、FD 数是否平稳（无泄漏）。
