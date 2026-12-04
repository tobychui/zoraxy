package dynroute

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// CompiledScript is an immutable, read-only bytecode prototype. It is safe to
// share across concurrently executing LStates (gopher-lua guarantees this).
type CompiledScript struct {
	Proto    *lua.FunctionProto
	Version  int
	Checksum string
	// Dynamic is true when the script reads request headers or emits headers.
	// Results from such scripts are request-specific and must not be cached.
	Dynamic bool
}

// LuaEngine owns the compiled-script cache and the pool of isolated LStates.
type LuaEngine struct {
	cache sync.Map // key: "<ruleID>|<version>" -> *CompiledScript
	pool  sync.Pool
}

// NewLuaEngine creates a Lua engine with a fully sandboxed state pool.
func NewLuaEngine() *LuaEngine {
	e := &LuaEngine{}
	e.pool.New = func() interface{} {
		L := lua.NewState(lua.Options{
			SkipOpenLibs:        true,
			CallStackSize:       64,
			RegistrySize:        256,
			RegistryMaxSize:     1024,
			RegistryGrowStep:    32,
			MinimizeStackMemory: true,
			IncludeGoStackTrace: false,
		})
		// Open only the libraries a route script needs to parse its input.
		// os, io, debug, coroutine and package are never opened, so there is no
		// file/process/environment access and no dynamic module loading.
		L.Push(L.NewFunction(lua.OpenBase))
		L.Call(0, 0)
		for _, fn := range []lua.LGFunction{lua.OpenTable, lua.OpenString, lua.OpenMath} {
			L.Push(L.NewFunction(fn))
			L.Call(0, 0)
		}
		// Base library exposes escape hatches that must not reach a script.
		for _, name := range []string{
			"dofile", "loadfile", "load", "loadstring", "require", "module",
			"collectgarbage", "newproxy", "setfenv", "getfenv", "print",
		} {
			L.SetGlobal(name, lua.LNil)
		}
		// string.rep allocates inside a single Go call (not interruptible by the
		// VM context), so bound it to avoid an out-of-memory slip.
		if str, ok := L.GetGlobal("string").(*lua.LTable); ok {
			str.RawSetString("rep", L.NewFunction(func(L *lua.LState) int {
				s := L.CheckString(1)
				n := L.CheckInt(2)
				if n < 0 || len(s)*n > 1<<16 {
					L.RaiseError("string.rep result too large")
					return 0
				}
				L.Push(lua.LString(strings.Repeat(s, n)))
				return 1
			}))
		}
		return L
	}
	return e
}

// Compile parses and compiles a script WITHOUT executing it. This doubles as
// the syntax check used by the editor UI.
func (e *LuaEngine) Compile(source, name string) (*CompiledScript, error) {
	stmts, err := parse.Parse(strings.NewReader(source), name)
	if err != nil {
		return nil, fmt.Errorf("syntax error: %w", err)
	}
	proto, err := lua.Compile(stmts, name)
	if err != nil {
		return nil, fmt.Errorf("compile error: %w", err)
	}
	sum := sha256.Sum256([]byte(source))
	// A script is non-cacheable only if it reads request data at runtime. The
	// returned headers table is a constant unless its values come from
	// getHeader(), which this check already catches. (Matching the literal
	// "headers" would wrongly flag scripts that merely assign route.headers.)
	dynamic := strings.Contains(source, "getHeader") ||
		strings.Contains(source, "setHeader") ||
		strings.Contains(source, "reject")
	return &CompiledScript{Proto: proto, Checksum: fmt.Sprintf("%x", sum), Dynamic: dynamic}, nil
}

// Check only validates syntax.
func (e *LuaEngine) Check(source string) error {
	_, err := e.Compile(source, "check")
	return err
}

// Get returns the cached compiled script for the rule's active version,
// compiling it at most once. LoadOrStore prevents duplicate compilation
// under concurrent cache misses.
func (e *LuaEngine) Get(rule *Rule) (*CompiledScript, error) {
	key := rule.ID + "|" + strconv.Itoa(rule.ActiveVersion)
	if v, ok := e.cache.Load(key); ok {
		return v.(*CompiledScript), nil
	}
	cs, err := e.Compile(rule.ActiveSource(), key)
	if err != nil {
		return nil, err
	}
	cs.Version = rule.ActiveVersion
	actual, _ := e.cache.LoadOrStore(key, cs)
	return actual.(*CompiledScript), nil
}

// Invalidate drops every compiled version of a rule (called on save/rollback).
func (e *LuaEngine) Invalidate(ruleID string) {
	prefix := ruleID + "|"
	e.cache.Range(func(k, _ interface{}) bool {
		if strings.HasPrefix(k.(string), prefix) {
			e.cache.Delete(k)
		}
		return true
	})
}

// Execute runs a compiled script in a fresh, isolated execution environment.
// Each call acquires its own LState from the pool; no globals are shared.
func (e *LuaEngine) Execute(ctx context.Context, script *CompiledScript, host string, headers http.Header, timeout time.Duration) (route *ResolvedRoute, err error) {
	L := e.pool.Get().(*lua.LState)
	defer func() {
		L.RemoveContext()
		if rec := recover(); rec != nil {
			// A Go-side panic must never propagate into the HTTP handler.
			L.Close()
			err = fmt.Errorf("lua execution panic: %v", rec)
			route = nil
			return
		}
		e.pool.Put(L)
	}()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// SetContext is checked at each VM instruction boundary (cooperative).
	L.SetContext(runCtx)

	fn := L.NewFunctionFromProto(script.Proto)
	outHeaders := make(map[string]string)
	// The script's globals live in a fresh per-request table, so it cannot
	// pollute the shared state. Reads fall through to the real standard library
	// (string/table/math/tonumber/...), which is opened in the pool.
	env := L.NewTable()
	env.RawSetString("host", lua.LString(host))
	env.RawSetString("zoraxy", newZoraxyModule(L, headers, outHeaders))
	meta := L.NewTable()
	meta.RawSetString("__index", L.Get(lua.GlobalsIndex))
	L.SetMetatable(env, meta)
	// SetFEnv binds the script's _ENV to that per-request table: any globals
	// the script creates are discarded when the call returns.
	L.SetFEnv(fn, env)
	L.Push(fn)
	if callErr := L.PCall(0, 1, nil); callErr != nil {
		return nil, callErr
	}
	ret := L.Get(-1)
	L.Pop(1)
	route, err = routeFromLuaValue(ret, outHeaders)
	if route != nil {
		route.Dynamic = script.Dynamic
	}
	return route, err
}

// ExecuteSource compiles and executes a script without touching the cache.
// Used by the "test script" editor action.
func (e *LuaEngine) ExecuteSource(ctx context.Context, source, host string, headers http.Header, timeout time.Duration) (*ResolvedRoute, error) {
	cs, err := e.Compile(source, "test")
	if err != nil {
		return nil, err
	}
	return e.Execute(ctx, cs, host, headers, timeout)
}

func routeFromLuaValue(v lua.LValue, outHeaders map[string]string) (*ResolvedRoute, error) {
	if v == lua.LNil {
		return nil, nil // script declines the request
	}
	tbl, ok := v.(*lua.LTable)
	if !ok {
		return nil, errors.New("script must return a table or nil")
	}
	// Lua-side auth: a script may answer the request itself instead of routing.
	// Checked before upstream so a reject needs no upstream.
	if rj, ok := tbl.RawGetString("reject").(*lua.LTable); ok {
		rej := &RejectResponse{
			Status:   int(lua.LVAsNumber(rj.RawGetString("status"))),
			Body:     lua.LVAsString(rj.RawGetString("body")),
			Redirect: lua.LVAsString(rj.RawGetString("redirect")),
		}
		if h, ok := rj.RawGetString("headers").(*lua.LTable); ok {
			rej.Headers = map[string]string{}
			h.ForEach(func(k, val lua.LValue) {
				name := lua.LVAsString(k)
				if validHeaderName(name) {
					rej.Headers[name] = lua.LVAsString(val)
				}
			})
		}
		if rej.Status == 0 && rej.Redirect == "" {
			rej.Status = 403
		}
		return &ResolvedRoute{Reject: rej}, nil
	}
	upstream := lua.LVAsString(tbl.RawGetString("upstream"))
	if upstream == "" {
		return nil, nil // no upstream means "no match"
	}
	scheme := strings.ToLower(lua.LVAsString(tbl.RawGetString("scheme")))
	if scheme == "" {
		scheme = "http"
	}
	// A script may also return headers = { ["X-Foo"] = "bar" }.
	if h, ok := tbl.RawGetString("headers").(*lua.LTable); ok {
		h.ForEach(func(k, v lua.LValue) {
			setScriptHeader(outHeaders, lua.LVAsString(k), lua.LVAsString(v))
		})
	}
	// Fold setTinyAuth() pseudo-headers into the route, then drop them.
	var tinyauth *TinyAuthOverride
	if endpoint, ok := outHeaders["__tinyauth_endpoint"]; ok {
		tinyauth = &TinyAuthOverride{Endpoint: endpoint}
		if ms, err := strconv.Atoi(outHeaders["__tinyauth_timeout"]); err == nil {
			tinyauth.TimeoutMs = ms
		}
		delete(outHeaders, "__tinyauth_endpoint")
		delete(outHeaders, "__tinyauth_timeout")
	}
	route := &ResolvedRoute{
		Upstream:            upstream,
		Scheme:              scheme,
		AuthRequired:        lua.LVAsBool(tbl.RawGetString("auth")),
		Headers:             outHeaders,
		SkipTLSVerify:       lua.LVAsBool(tbl.RawGetString("tlsSkipVerify")),
		ForceHTTP11:         lua.LVAsBool(tbl.RawGetString("http11")),
		AllowWebSocket:      lua.LVAsBool(tbl.RawGetString("websocket")),
		WebsocketTimeoutSec: int(lua.LVAsNumber(tbl.RawGetString("websocketTimeout"))),
		ResponseTimeoutSec:  int(lua.LVAsNumber(tbl.RawGetString("responseTimeout"))),
		PreserveHostHeader:  lua.LVAsBool(tbl.RawGetString("preserveHost")),
		DisableCompression:  lua.LVAsBool(tbl.RawGetString("disableCompression")),
		MaxRequestBytes:     int64(lua.LVAsNumber(tbl.RawGetString("maxRequestBytes"))),
		TinyAuth:            tinyauth,
	}
	if ta, ok := tbl.RawGetString("tinyauth").(*lua.LTable); ok {
		route.TinyAuth = &TinyAuthOverride{
			Endpoint:  lua.LVAsString(ta.RawGetString("endpoint")),
			TimeoutMs: int(lua.LVAsNumber(ta.RawGetString("timeoutMs"))),
		}
	}
	if rh, ok := tbl.RawGetString("requestHeaders").(*lua.LTable); ok {
		rh.ForEach(func(k, v lua.LValue) { setScriptHeader(outHeaders, lua.LVAsString(k), lua.LVAsString(v)) })
	}
	if rr, ok := tbl.RawGetString("requestRemove").(*lua.LTable); ok {
		rr.ForEach(func(_, v lua.LValue) { route.RequestRemove = append(route.RequestRemove, lua.LVAsString(v)) })
	}
	if rh, ok := tbl.RawGetString("responseHeaders").(*lua.LTable); ok {
		route.ResponseHeaders = map[string]string{}
		rh.ForEach(func(k, v lua.LValue) {
			name := lua.LVAsString(k)
			if validHeaderName(name) {
				route.ResponseHeaders[name] = lua.LVAsString(v)
			}
		})
	}
	if rr, ok := tbl.RawGetString("responseRemove").(*lua.LTable); ok {
		rr.ForEach(func(_, v lua.LValue) { route.ResponseRemove = append(route.ResponseRemove, lua.LVAsString(v)) })
	}
	route.CookieDomain = lua.LVAsString(tbl.RawGetString("cookieDomain"))
	route.CookiePath = lua.LVAsString(tbl.RawGetString("cookiePath"))
	route.InterceptErrors = lua.LVAsBool(tbl.RawGetString("interceptErrors"))
	route.ErrorPage = lua.LVAsString(tbl.RawGetString("errorPage"))
	route.ErrorStatus = int(lua.LVAsNumber(tbl.RawGetString("errorStatus")))
	route.RealIPHeader = lua.LVAsBool(tbl.RawGetString("realIp"))
	route.HostHeader = lua.LVAsString(tbl.RawGetString("proxyHost"))
	route.StripPrefix = lua.LVAsString(tbl.RawGetString("stripPrefix"))
	route.TLSServerName = lua.LVAsString(tbl.RawGetString("tlsServerName"))
	if rd, ok := tbl.RawGetString("redirect").(*lua.LTable); ok {
		route.Redirect = &RedirectRewrite{
			From: lua.LVAsString(rd.RawGetString("from")),
			To:   lua.LVAsString(rd.RawGetString("to")),
		}
	}
	return route, nil
}

// newZoraxyModule exposes the narrow, side-effecting helpers a route script
// needs (read/write headers, override TinyAuth). It does NOT parse the host:
// host parsing belongs to the script, using the safe string subset below.
func newZoraxyModule(L *lua.LState, headers http.Header, out map[string]string) *lua.LTable {
	mod := L.NewTable()
	mod.RawSetString("getHeader", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		if !luaCanReadHeader(name) {
			L.Push(lua.LNil)
			return 1
		}
		L.Push(lua.LString(headers.Get(name)))
		return 1
	}))
	mod.RawSetString("setHeader", L.NewFunction(func(L *lua.LState) int {
		if !setScriptHeader(out, L.CheckString(1), L.CheckString(2)) {
			L.RaiseError("refused to set reserved or invalid header")
			return 0
		}
		L.Push(lua.LTrue)
		return 1
	}))
	// zoraxy.setTinyAuth(endpoint, timeoutMs) overrides the global TinyAuth
	// endpoint for this route. The value is administrator script output, never
	// client input.
	mod.RawSetString("setTinyAuth", L.NewFunction(func(L *lua.LState) int {
		endpoint := L.CheckString(1)
		if strings.ContainsAny(endpoint, "\r\n") || len(endpoint) > 512 {
			L.RaiseError("invalid TinyAuth endpoint")
			return 0
		}
		timeout := L.OptInt(2, 0)
		out["__tinyauth_endpoint"] = endpoint
		out["__tinyauth_timeout"] = strconv.Itoa(timeout)
		L.Push(lua.LTrue)
		return 1
	}))
	return mod
}

// luaCanReadHeader allows any well-formed header EXCEPT trusted identity and
// forwarding headers, which the script must never be able to read (a client
// could spoof them before our stripping step).
func luaCanReadHeader(name string) bool {
	if !validHeaderName(name) {
		return false
	}
	for _, blocked := range identityHeaders {
		if strings.EqualFold(blocked, name) {
			return false
		}
	}
	return true
}

// setScriptHeader validates a script-provided header. Trusted identity and
// forwarding headers can never be set from Lua.
func setScriptHeader(out map[string]string, name, value string) bool {
	if !validHeaderName(name) || len(name) > 128 || len(value) > 512 {
		return false
	}
	for _, blocked := range identityHeaders {
		if strings.EqualFold(blocked, name) {
			return false
		}
	}
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	out[name] = value
	return true
}

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '-', '_':
		default:
			return false
		}
	}
	return true
}
