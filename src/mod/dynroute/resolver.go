package dynroute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
)

// Engine owns the configuration, the Lua script cache and the shared proxy.
//
// A rule is a named script. It never matches Hosts; a Proxy Host binds to a
// rule explicitly (HTTP Proxy -> Dynamic Route -> rule), and the script
// decides the upstream for that Host.
type Engine struct {
	mu         sync.RWMutex
	config     *Config
	configPath string
	lua        *LuaEngine
	validator  *Validator
	auth       *TinyAuthProvider
	proxy      *Proxy
	// forwardAuth delegates auth=true dynamic routes to Zoraxy's shared
	// Forward Auth provider (a single global address; TinyAuth/Authelia/…).
	// When nil, the built-in TinyAuthProvider (auth) is used instead.
	forwardAuth ForwardAuthenticator
	// routeCache memoizes host->route for scripts that do not read request
	// headers (script.Dynamic == false). The script's output is a pure function
	// of the host, so caching it is safe; Dynamic scripts are never cached.
	// Entries are invalidated whenever the rule changes (updateLocked).
	routeCache *ttlcache.Cache[string, *ResolvedRoute]
}

// ForwardAuthenticator runs a shared forward-auth check for a dynamic route.
// It writes any denial response itself and returns nil when the request may
// proceed. This is the same provider the rest of Zoraxy uses, so dynamic hosts
// share one auth address instead of each configuring their own.
type ForwardAuthenticator interface {
	Authenticate(w http.ResponseWriter, r *http.Request) error
}

// SetForwardAuthenticator wires Zoraxy's shared Forward Auth provider into the
// dynamic router. Called once at startup. Safe to call before any request.
func (e *Engine) SetForwardAuthenticator(f ForwardAuthenticator) {
	e.mu.Lock()
	e.forwardAuth = f
	e.mu.Unlock()
}

// NewEngine loads (or creates) the configuration and pre-compiles every
// enabled script. A malformed script disables that rule instead of aborting
// startup.
func NewEngine(configPath string) (*Engine, error) {
	e := &Engine{
		configPath: configPath,
		lua:        NewLuaEngine(),
		routeCache: ttlcache.New(
			ttlcache.WithTTL[string, *ResolvedRoute](5*time.Minute),
			ttlcache.WithCapacity[string, *ResolvedRoute](4096),
		),
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0775); err != nil {
		return nil, err
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	err = e.applyConfigLocked(cfg)
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return e, nil
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		cfg := DefaultConfig()
		if err := writeConfigAtomic(path, cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("invalid dynroute config: %w", err)
	}
	return cfg, nil
}

func writeConfigAtomic(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// applyConfigLocked installs a normalized config and rebuilds derived runtime
// objects. The caller must hold e.mu for writing.
func (e *Engine) applyConfigLocked(cfg *Config) error {
	if err := NormalizeConfig(cfg); err != nil {
		return err
	}
	for _, rule := range cfg.Rules {
		if rule.Enabled {
			if _, err := e.lua.Get(rule); err != nil {
				// A broken script must never take the proxy down.
				rule.Enabled = false
			}
		}
	}

	validator, err := NewValidator(cfg)
	if err != nil {
		return err
	}
	newProxy := NewProxy(cfg)
	if e.proxy != nil {
		_ = e.proxy.Close()
	}

	e.config = cfg
	e.validator = validator
	e.auth = NewTinyAuthProvider(&cfg.Auth)
	e.proxy = newProxy
	return nil
}

// Config returns a deep copy of the active configuration.
func (e *Engine) Config() *Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	data, _ := json.Marshal(e.config)
	out := DefaultConfig()
	_ = json.Unmarshal(data, out)
	return out
}

// ConfigNoLockCopy returns a deep copy; caller must hold e.mu.
func (e *Engine) ConfigNoLockCopy() *Config {
	data, _ := json.Marshal(e.config)
	out := DefaultConfig()
	_ = json.Unmarshal(data, out)
	return out
}

func (e *Engine) updateLocked(mutate func(*Config) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.config.Rules {
		e.lua.Invalidate(r.ID)
	}
	cfg := e.ConfigNoLockCopy()
	if err := mutate(cfg); err != nil {
		return err
	}
	if err := e.applyConfigLocked(cfg); err != nil {
		return err
	}
	// Any configuration change can alter resolved routes; drop the memoized
	// host->route entries so the next request re-runs the script.
	e.routeCache.DeleteAll()
	return writeConfigAtomic(e.configPath, cfg)
}

// TestScript compiles and executes arbitrary source in an isolated state.
// Used by the editor's "test script" action; it never connects upstream.
func (e *Engine) TestScript(ctx context.Context, source, host string, headers http.Header) (*ResolvedRoute, error) {
	e.mu.RLock()
	cfg := e.config
	e.mu.RUnlock()
	timeout := 20 * time.Millisecond
	if cfg != nil && cfg.LuaTimeoutMs > 0 {
		timeout = time.Duration(cfg.LuaTimeoutMs) * time.Millisecond
	}
	route, err := e.lua.ExecuteSource(ctx, source, host, headers, timeout)
	if err != nil {
		return nil, err
	}
	if route == nil {
		return nil, fmt.Errorf("script did not return a route for host %q", host)
	}
	return route, nil
}

// TestRule runs a rule's active script without connecting upstream.
func (e *Engine) TestRule(ctx context.Context, ruleID, host string, headers http.Header) (*ResolvedRoute, error) {
	e.mu.RLock()
	cfg := e.config
	e.mu.RUnlock()
	if cfg == nil {
		return nil, errNotReady
	}
	rule := cfg.FindRule(ruleID)
	if rule == nil {
		return nil, errRuleNotFound
	}
	return e.TestScript(ctx, rule.ActiveSource(), host, headers)
}

var errNotReady = errors.New("dynamic routing not ready")
var errRuleNotFound = errors.New("rule not found")
