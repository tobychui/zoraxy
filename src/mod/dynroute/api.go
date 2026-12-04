package dynroute

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"imuslab.com/zoraxy/mod/auth"
)

// RegisterDynamicRouteAPIs mounts all management endpoints on Zoraxy's
// auth-protected (and CSRF-protected) admin router. The getter is used at
// request time because the proxy (which owns the engine) starts in a goroutine
// and may not be ready when the admin APIs are registered.
func RegisterDynamicRouteAPIs(authRouter *auth.RouterDef, getEngine func() *Engine) {
	wrap := func(h func(*Engine, http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			engine := getEngine()
			if engine == nil {
				http.Error(w, "dynamic routing not ready", http.StatusServiceUnavailable)
				return
			}
			h(engine, w, r)
		}
	}
	_ = authRouter.HandleFunc("/api/dynroute/config", wrap((*Engine).handleConfig))
	_ = authRouter.HandleFunc("/api/dynroute/rule", wrap((*Engine).handleRuleCollection))
	_ = authRouter.HandleFunc("/api/dynroute/rule/", wrap((*Engine).handleRuleItem))
	_ = authRouter.HandleFunc("/api/dynroute/script/", wrap((*Engine).handleScript))
	_ = authRouter.HandleFunc("/api/dynroute/rules", wrap((*Engine).handleRuleList))
}

func toHeader(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v interface{}) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

func (e *Engine) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, e.Config())
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var patch Config
	if err := readJSON(r, &patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	err := e.updateLocked(func(cfg *Config) error {
		cfg.Enabled = patch.Enabled
		if patch.MaxHostLen > 0 {
			cfg.MaxHostLen = patch.MaxHostLen
		}
		if patch.LuaTimeoutMs > 0 {
			cfg.LuaTimeoutMs = patch.LuaTimeoutMs
		}
		if patch.MaxIdleConns > 0 {
			cfg.MaxIdleConns = patch.MaxIdleConns
		}
		cfg.AllowIPv6 = patch.AllowIPv6
		cfg.SkipTLSValidation = patch.SkipTLSValidation
		if len(patch.AllowedSubnets) > 0 {
			cfg.AllowedSubnets = patch.AllowedSubnets
		}
		// Auth settings: the enabled master switch always applies; the rest only
		// when provided (so a patch that only toggles Enabled won't wipe them).
		cfg.Auth.Enabled = patch.Auth.Enabled
		if patch.Auth.Endpoint != "" {
			cfg.Auth.Endpoint = patch.Auth.Endpoint
		}
		if patch.Auth.TimeoutMs > 0 {
			cfg.Auth.TimeoutMs = patch.Auth.TimeoutMs
		}
		if len(patch.Auth.TrustedHeaders) > 0 {
			cfg.Auth.TrustedHeaders = patch.Auth.TrustedHeaders
		}
		if patch.Auth.AdminNoAuthHosts != nil {
			cfg.Auth.AdminNoAuthHosts = patch.Auth.AdminNoAuthHosts
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (e *Engine) handleRuleCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var rule Rule
	if err := readJSON(r, &rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if rule.ID == "" {
		rule.ID = uuid.NewString()
	}
	rule.Versions = []*ScriptVersion{{Version: 1, Source: DefaultScript, Note: "initial"}}
	rule.ActiveVersion = 1
	rule.UpdatedAt = time.Now().Unix()
	if err := e.lua.Check(rule.ActiveSource()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	err := e.updateLocked(func(cfg *Config) error {
		if cfg.FindRule(rule.ID) != nil {
			return fmt.Errorf("rule id already exists: %s", rule.ID)
		}
		cfg.Rules = append(cfg.Rules, &rule)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": rule.ID})
}

// parseRulePath accepts /api/dynroute/rule/<id>[/<action>].
func parseRulePath(path string) (id, action string) {
	rest := strings.TrimPrefix(path, "/api/dynroute/rule/")
	rest = strings.Trim(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 {
		return "", ""
	}
	id = parts[0]
	if len(parts) > 1 {
		action = parts[1]
	}
	return id, action
}

func (e *Engine) handleRuleItem(w http.ResponseWriter, r *http.Request) {
	id, action := parseRulePath(r.URL.Path)
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing rule id"})
		return
	}
	switch {
	case r.Method == http.MethodDelete && action == "":
		err := e.updateLocked(func(cfg *Config) error {
			for i, rule := range cfg.Rules {
				if rule.ID == id {
					cfg.Rules = append(cfg.Rules[:i], cfg.Rules[i+1:]...)
					return nil
				}
			}
			return fmt.Errorf("rule not found: %s", id)
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		e.lua.Invalidate(id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case r.Method == http.MethodPut && action == "":
		var patch Rule
		if err := readJSON(r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		err := e.updateLocked(func(cfg *Config) error {
			rule := cfg.FindRule(id)
			if rule == nil {
				return fmt.Errorf("rule not found: %s", id)
			}
			if patch.Name != "" {
				rule.Name = patch.Name
			}
			rule.Description = patch.Description
			rule.Enabled = patch.Enabled
			rule.AllowNoAuth = patch.AllowNoAuth
			rule.UpdatedAt = time.Now().Unix()
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case r.Method == http.MethodPost && action == "toggle":
		var body struct{ Enabled bool `json:"enabled"` }
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		err := e.updateLocked(func(cfg *Config) error {
			rule := cfg.FindRule(id)
			if rule == nil {
				return fmt.Errorf("rule not found")
			}
			rule.Enabled = body.Enabled
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case r.Method == http.MethodPost && action == "test":
		var body struct {
			Host    string            `json:"host"`
			Headers map[string]string `json:"headers"`
		}
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		route, err := e.TestRule(r.Context(), id, body.Host, toHeader(body.Headers))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, route)

	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func parseScriptPath(path string) (id, action string) {
	rest := strings.TrimPrefix(path, "/api/dynroute/script/")
	rest = strings.Trim(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 {
		return "", ""
	}
	id = parts[0]
	if len(parts) > 1 {
		action = parts[1]
	}
	return id, action
}

func (e *Engine) handleScript(w http.ResponseWriter, r *http.Request) {
	id, action := parseScriptPath(r.URL.Path)
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing rule id"})
		return
	}
	cfg := e.Config()
	rule := cfg.FindRule(id)
	if rule == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}

	switch {
	case r.Method == http.MethodGet && action == "":
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"source":        rule.ActiveSource(),
			"activeVersion": rule.ActiveVersion,
			"versions":      rule.Versions,
		})

	case r.Method == http.MethodPut && action == "":
		var body struct {
			Source string `json:"source"`
			Note   string `json:"note"`
		}
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := e.lua.Check(body.Source); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		newVersion := 1
		for _, v := range rule.Versions {
			if v.Version >= newVersion {
				newVersion = v.Version + 1
			}
		}
		sum := sha256.Sum256([]byte(body.Source))
		version := &ScriptVersion{
			Version:   newVersion,
			Source:    body.Source,
			Checksum:  fmt.Sprintf("%x", sum),
			Note:      body.Note,
			CreatedAt: time.Now().Unix(),
		}
		err := e.updateLocked(func(c *Config) error {
			target := c.FindRule(id)
			if target == nil {
				return fmt.Errorf("rule not found")
			}
			target.Versions = append(target.Versions, version)
			target.ActiveVersion = newVersion
			if len(target.Versions) > 20 {
				target.Versions = target.Versions[len(target.Versions)-20:]
			}
			target.UpdatedAt = time.Now().Unix()
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"version": newVersion})

	case r.Method == http.MethodPost && action == "check":
		var body struct{ Source string `json:"source"` }
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := e.lua.Check(body.Source); err != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false, "errors": []string{err.Error()}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "errors": []string{}})

	case r.Method == http.MethodPost && action == "test":
		var body struct {
			Source  string            `json:"source"`
			Host    string            `json:"host"`
			Headers map[string]string `json:"headers"`
		}
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if body.Source == "" {
			body.Source = rule.ActiveSource()
		}
		route, err := e.TestScript(r.Context(), body.Source, body.Host, toHeader(body.Headers))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, route)

	case r.Method == http.MethodPost && action == "rollback":
		var body struct{ Version int `json:"version"` }
		if err := readJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		err := e.updateLocked(func(c *Config) error {
			target := c.FindRule(id)
			if target == nil {
				return fmt.Errorf("rule not found")
			}
			for _, v := range target.Versions {
				if v.Version == body.Version {
					target.ActiveVersion = body.Version
					return nil
				}
			}
			return fmt.Errorf("version %d not found", body.Version)
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	case r.Method == http.MethodPost && action == "default":
		err := e.updateLocked(func(c *Config) error {
			target := c.FindRule(id)
			if target == nil {
				return fmt.Errorf("rule not found")
			}
			for _, v := range target.Versions {
				if v.Source == DefaultScript {
					target.ActiveVersion = v.Version
					return nil
				}
			}
			target.Versions = append(target.Versions, &ScriptVersion{
				Version: len(target.Versions) + 1, Source: DefaultScript, Note: "built-in default", CreatedAt: time.Now().Unix(),
			})
			target.ActiveVersion = target.Versions[len(target.Versions)-1].Version
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// handleRuleList returns a compact list for the "Dynamic Route" selector on
// the HTTP Proxy host edit form.
func (e *Engine) handleRuleList(w http.ResponseWriter, _ *http.Request) {
	cfg := e.Config()
	rules := make([]map[string]interface{}, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		rules = append(rules, map[string]interface{}{
			"id": r.ID, "name": r.Name, "enabled": r.Enabled,
			"description": r.Description,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"enabled": cfg.Enabled, "rules": rules})
}


