package zorxauth

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
	"imuslab.com/zoraxy/mod/netutils"
)

// validateTOTPCode is a thin wrapper so that gateway.go can validate
// TOTP codes without a direct call-site import of the otp package elsewhere.
func validateTOTPCode(code, secret string) bool {
	return totp.Validate(code, secret)
}

//go:embed auth.html
var authPageHTML []byte

//go:embed noaccess.html
var noAccessHTML []byte

//go:embed logout.html
var logoutHTML []byte

//go:embed favicon.png
var faviconPNG []byte

//go:embed wallpaper.svg
var wallpaperSVG []byte

//go:embed logo_white.svg
var logoWhiteSVG []byte

// BRANDING_ASSET_PATH is the URL prefix the login page uses to reference its
// customizable resources, e.g. /assets/branding/wallpaper
const BRANDING_ASSET_PATH = "/assets/branding/"

// GatewayServer represents the authentication gateway HTTP server
type GatewayServer struct {
	server *http.Server
	router *AuthRouter
	mu     sync.RWMutex
	mux    *http.ServeMux
}

// NewGatewayServer creates a new gateway server instance
func NewGatewayServer(router *AuthRouter) *GatewayServer {
	mux := http.NewServeMux()
	gs := &GatewayServer{
		router: router,
		mux:    mux,
	}

	// Register routes
	mux.HandleFunc("/", gs.handleAuthPage)
	mux.HandleFunc("/noaccess", gs.handleNoAccessPage)
	mux.HandleFunc("/favicon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(faviconPNG)
	})
	// Branding assets. Each serves the administrator's upload when one exists,
	// otherwise the go:embed default. See customization.go.
	mux.HandleFunc(BRANDING_ASSET_PATH, func(w http.ResponseWriter, r *http.Request) {
		assetKey := strings.TrimPrefix(r.URL.Path, BRANDING_ASSET_PATH)
		if _, ok := assetSpecs[assetKey]; !ok {
			http.NotFound(w, r)
			return
		}
		gs.router.ServeBrandingAsset(w, r, assetKey)
	})
	mux.HandleFunc("/login", gs.handleLogin)
	mux.HandleFunc("/logout", gs.handleLogout)
	mux.HandleFunc("/totp-verify", gs.handleTOTPVerify)
	mux.HandleFunc("/passkey/auth/begin", gs.handlePasskeyAuthBegin)
	mux.HandleFunc("/passkey/auth/complete", gs.handlePasskeyAuthComplete)
	mux.HandleFunc("/user", gs.handleUserPortal)
	mux.HandleFunc("/user/api/", gs.handleUserPortalAPI)

	return gs
}

// Start starts the gateway server on the configured port
func (gs *GatewayServer) Start() error {
	gs.mu.Lock()
	defer gs.mu.Unlock()

	if gs.server != nil {
		return fmt.Errorf("gateway server is already running")
	}

	if !gs.router.Options.EnableAuthGateway {
		return fmt.Errorf("authentication gateway is disabled")
	}

	port := gs.router.Options.GatewayPort
	if port == 0 {
		port = 5489
	}

	gs.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      gs.mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in a goroutine
	go func() {
		if gs.router.Logger != nil {
			gs.router.Logger.PrintAndLog("zorxauth", fmt.Sprintf("Starting authentication gateway on port %d", port), nil)
		}

		if err := gs.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			if gs.router.Logger != nil {
				gs.router.Logger.PrintAndLog("zorxauth", fmt.Sprintf("Gateway server error: %v", err), err)
			}
		}
	}()

	return nil
}

// Stop stops the gateway server
func (gs *GatewayServer) Stop() error {
	gs.mu.Lock()
	defer gs.mu.Unlock()

	if gs.server == nil {
		return fmt.Errorf("gateway server is not running")
	}

	if gs.router.Logger != nil {
		gs.router.Logger.PrintAndLog("zorxauth", "Stopping authentication gateway", nil)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := gs.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("failed to shutdown gateway server: %w", err)
	}

	gs.server = nil
	return nil
}

// Restart restarts the gateway server
func (gs *GatewayServer) Restart() error {
	if gs.router.Logger != nil {
		gs.router.Logger.PrintAndLog("zorxauth", "Restarting authentication gateway", nil)
	}

	// Stop the server if it's running
	gs.mu.RLock()
	isRunning := gs.server != nil
	gs.mu.RUnlock()

	if isRunning {
		if err := gs.Stop(); err != nil {
			return fmt.Errorf("failed to stop gateway during restart: %w", err)
		}
		// Give it a moment to fully stop
		time.Sleep(100 * time.Millisecond)
	}

	// Start the server
	return gs.Start()
}

// IsRunning returns whether the gateway server is currently running
func (gs *GatewayServer) IsRunning() bool {
	gs.mu.RLock()
	defer gs.mu.RUnlock()
	return gs.server != nil
}

/*
	Authentication Gateway Handlers
	These handlers serve the authentication pages and process login/logout requests.
*/

// handleAuthPage serves the authentication/login page
func (gs *GatewayServer) handleAuthPage(w http.ResponseWriter, r *http.Request) {
	// Check if gateway is enabled
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	// Check if the user already has a valid session cookie in the SSO portal
	// if yes, grant access without showing the login page and directly redirect to the original
	// request domain set session URL with a one-time validation code
	ssoUser := gs.router.getSSOSessionUser(r)
	if ssoUser != nil {
		redirectURL := r.URL.Query().Get("redirect")
		if redirectURL == "" {
			redirectURL = "/user" // default to user portal if redirect URL is missing
			http.Redirect(w, r, redirectURL, http.StatusTemporaryRedirect)
			return
		}

		target, err := gs.resolveRedirect(r, redirectURL)
		if err != nil {
			http.Error(w, "Invalid redirect target", http.StatusBadRequest)
			return
		}
		if target.isGateway {
			// Already signed in on the gateway, no session_id is needed
			http.Redirect(w, r, target.url.String(), http.StatusSeeOther)
			return
		}

		if gs.router.ValidateUserAccessToHost(ssoUser.Username, target.host) {
			// Renew the gateway session expiry time since the user is actively using it
			rememberMe := false
			cookie, cookieErr := r.Cookie(gs.router.Options.CookieName)
			if cookieErr == nil && cookie.Value != "" {
				// Load the existing gateway session
				if sessionData, exists := gs.router.gatewaySessionStore.Load(cookie.Value); exists {
					if gatewaySession, ok := sessionData.(*GatewaySession); ok {
						// Extend the session expiry time, keeping the "Remember Me"
						// duration if the session was created with it
						rememberMe = gatewaySession.RememberMe
						renewDuration := gs.router.Options.CookieDuration
						if rememberMe {
							renewDuration = gs.router.Options.CookieDurationRememberMe
						}
						// Update a copy, other requests may be reading the stored one
						renewed := *gatewaySession
						renewed.Expiry = time.Now().Add(time.Duration(renewDuration) * time.Second)
						gs.router.replaceGatewaySession(cookie.Value, gatewaySession, &renewed)
					}
				}
			}

			sessionId := gs.router.generateValidationCodeForUser(ssoUser, target.host)
			sessionSetURL := fmt.Sprintf("%s?session_id=%s&redirect=%s",
				gs.router.sessionSetURL(target), sessionId, url.QueryEscape(redirectURL))
			if rememberMe {
				// Carry the "Remember Me" choice over so the target host issues
				// its session cookie with the remember-me duration as well
				sessionSetURL += "&remember_me=true"
			}
			http.Redirect(w, r, sessionSetURL, http.StatusSeeOther)
			return
		} else {
			// User doesn't have access to this host — send them to the no-access page
			// so they can choose to logout and switch to an account that has access.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(noAccessHTML)
			return
		}
	}

	// Serve the authentication page with the administrator's branding applied
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(gs.router.RenderAuthPage())
}

// resolveRedirect validates a redirect target and logs it when it is rejected
func (gs *GatewayServer) resolveRedirect(r *http.Request, redirectURL string) (*loginTarget, error) {
	target, err := gs.router.resolveLoginTarget(redirectURL, r.Host)
	if err != nil && gs.router.Logger != nil {
		gs.router.Logger.PrintAndLog("zorxauth", fmt.Sprintf("Rejected login redirect to %q: %v", redirectURL, err), nil)
	}
	return target, err
}

// writeInvalidRedirect answers a login request whose redirect target was rejected
func writeInvalidRedirect(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   "Invalid redirect target",
	})
}

// writeLoginSuccess tells the login page where to go after a completed login.
// A session_id is only issued when the user continues to a protected host.
func (gs *GatewayServer) writeLoginSuccess(w http.ResponseWriter, user *User, target *loginTarget, isDirectLogin bool, rememberMe bool) {
	response := map[string]interface{}{"success": true}
	if isDirectLogin {
		// User accessed the gateway domain directly with no redirect target,
		// send them to the user-management panel
		response["redirectTarget"] = "/user"
	} else if target.isGateway {
		response["redirectTarget"] = target.url.String()
	} else {
		response["sessionId"] = gs.router.generateValidationCodeForUser(user, target.host)
		response["redirectTarget"] = target.url.String()
		response["sessionSetURL"] = gs.router.sessionSetURL(target)
		response["rememberMe"] = rememberMe
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// handleLogin processes login requests
func (gs *GatewayServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Method not allowed",
		})
		return
	}

	clientIP := netutils.GetRequesterIPUntrusted(r)

	// --- Rate limiting: enforce per-minute attempt ceiling per IP ---
	if gs.router.Options.EnableRateLimit && gs.router.Options.RateLimitPerIp > 0 {
		if gs.router.getLoginAttemptCount(clientIP) >= int64(gs.router.Options.RateLimitPerIp) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "Too many login attempts. Please try again later.",
			})
			return
		}
	}
	gs.router.incrementLoginAttempt(clientIP)

	// Extract credentials
	username := r.FormValue("username")
	password := r.FormValue("password")

	// A login blocked by the password login policy is handled like a wrong password,
	// see loginFailedMessage
	passwordValid := gs.router.ValidateUsername(username, password)
	u, err := gs.router.getUserByUsernameOrEmail(username)
	policyBlocked := err == nil && !gs.router.isPasswordLoginAllowed(u)
	if policyBlocked && gs.router.Logger != nil {
		gs.router.Logger.PrintAndLog("zorxauth", fmt.Sprintf("Password login for user %q rejected by the password login policy", u.Username), nil)
	}

	if !passwordValid || err != nil || policyBlocked {
		// --- Exponential backoff on failed credential check ---
		if gs.router.Options.UseExpotentialBackoff {
			failures := gs.router.incrementLoginFailure(clientIP)
			// delay = 100ms * 2^(failures-1), capped at 30 s
			delay := 100 * time.Millisecond * (1 << uint(failures-1))
			const maxDelay = 30 * time.Second
			if delay > maxDelay || delay < 0 { // guard against int overflow on large failure counts
				delay = maxDelay
			}
			time.Sleep(delay)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   loginFailedMessage,
		})
		return
	}

	// Successful login: clear the consecutive-failure counter for this IP
	gs.router.loginFailureCounter.Delete(clientIP)

	rawRedirect := r.FormValue("redirect")
	redirectTarget := rawRedirect
	isDirectLogin := redirectTarget == "/"
	if redirectTarget == "/" {
		protocolScheme := "http"
		if r.URL.Scheme != "" {
			protocolScheme = r.URL.Scheme
		}
		redirectTarget = protocolScheme + "://" + r.Host + "/user" // default to user portal if redirect URL is missing
	}

	target, err := gs.resolveRedirect(r, redirectTarget)
	if err != nil {
		writeInvalidRedirect(w)
		return
	}

	if !gs.router.ValidateUserAccessToHost(u.Username, target.host) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Access to the requested host is not allowed for this user",
		})
		return
	}

	// User can access this host
	rememberMe := r.FormValue("rememberMe") == "on" || strings.EqualFold(r.FormValue("rememberMe"), "true")

	// If 2FA is enabled for this user, pause here and issue a short-lived pending
	// TOTP session so the client can supply the authenticator code.
	if u.Enable2FA {
		totpToken := gs.router.generateSessionToken()
		gs.router.pendingTOTPSessions.Store(totpToken, &PendingTOTPSession{
			Username:       u.Username,
			RedirectTarget: redirectTarget,
			IsDirectLogin:  isDirectLogin,
			RememberMe:     rememberMe,
			Expiry:         time.Now().Add(5 * time.Minute),
		})
		time.AfterFunc(5*time.Minute, func() {
			gs.router.pendingTOTPSessions.Delete(totpToken)
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success":      false,
			"require_totp": true,
			"totp_token":   totpToken,
		})
		return
	}

	// Generate a cookie for the authentication gateway domain with Domain
	// this way next time this user is redirected to the gateway for authentication,
	// the cookie will be included in the request and the gateway can recognize the user and skip the login step
	cookieDuration := gs.router.Options.CookieDuration
	if rememberMe {
		cookieDuration = gs.router.Options.CookieDurationRememberMe
	}
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")

	// Generate a session token and store it in the gateway session store
	sessionToken := gs.router.generateSessionToken()
	expiryTime := time.Now().Add(time.Duration(cookieDuration) * time.Second)
	gatewaySession := &GatewaySession{
		Username:   u.Username,
		UserID:     u.ID,
		Expiry:     expiryTime,
		RememberMe: rememberMe,
	}
	gs.router.storeGatewaySession(sessionToken, gatewaySession)

	// Set the gateway cookie
	http.SetCookie(w, &http.Cookie{
		Name:     gs.router.Options.CookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   cookieDuration,
	})

	// Schedule automatic removal from the store when the cookie expires
	time.AfterFunc(time.Duration(cookieDuration)*time.Second, func() {
		gs.router.removeGatewaySession(sessionToken)
	})

	gs.writeLoginSuccess(w, u, target, isDirectLogin, rememberMe)
}

// handleNoAccessPage serves the access-denied page when an authenticated user
// does not have permission for the requested host.
func (gs *GatewayServer) handleNoAccessPage(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(noAccessHTML)
}

// handleLogout processes logout requests.
// GET: Serves the logout page with user info and logout button
// POST: Invalidates all sessions (gateway and browser sessions) and clears cookies
func (gs *GatewayServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	// Handle GET request - serve logout page
	if r.Method == http.MethodGet {
		// Get current username for template replacement
		authenticated, username := gs.router.RequestIsAuthenticatedInSSO(w, r)
		if !authenticated {
			// If user is not authenticated show error
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("Unauthorized"))
			return
		}

		// Replace template placeholder with actual username
		pageContent := strings.ReplaceAll(string(logoutHTML), "{{username}}", username)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(pageContent))
		return
	}

	// Handle POST request - perform logout
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Get the current user from their session
	ssoUser := gs.router.getSSOSessionUser(r)
	if ssoUser == nil {
		// No valid session to logout from
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "No active session",
		})
		return
	}

	// Get the session cookie for the current browser
	cookie, err := r.Cookie(gs.router.Options.CookieName)
	if err == nil && cookie.Value != "" {
		// Remove from gateway session store
		gs.router.removeGatewaySession(cookie.Value)
	}

	// Remove all browser sessions of this user
	// This ensures the user is logged out from ALL devices/browsers
	gs.router.deleteBrowserSessionsOfUser(ssoUser.ID)

	// Expire the cookie in the current browser
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     gs.router.Options.CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
	})
}

func (gs *GatewayServer) ServeGatewayDisabled(w http.ResponseWriter, r *http.Request) bool {
	if !gs.router.Options.EnableAuthGateway {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Authentication gateway is disabled"))
		return true
	}
	return false
}

// handleTOTPVerify completes the second step of a 2FA login.
// The client posts the totp_token issued by handleLogin together with
// the 6-digit code from their authenticator app.
func (gs *GatewayServer) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Method not allowed",
		})
		return
	}

	totpToken := r.FormValue("totp_token")
	totpCode := r.FormValue("totp_code")

	if totpToken == "" || totpCode == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "totp_token and totp_code are required",
		})
		return
	}

	// Look up the pending session
	pendingObj, exists := gs.router.pendingTOTPSessions.Load(totpToken)
	if !exists {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid or expired TOTP session; please log in again",
		})
		return
	}

	pending, ok := pendingObj.(*PendingTOTPSession)
	if !ok || time.Now().After(pending.Expiry) {
		gs.router.pendingTOTPSessions.Delete(totpToken)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "TOTP session expired; please log in again",
		})
		return
	}

	// One-time use: consume the pending session immediately
	gs.router.pendingTOTPSessions.Delete(totpToken)

	// Fetch user and validate the TOTP code
	u, err := gs.router.getUserByUsername(pending.Username)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Internal server error",
		})
		return
	}

	// The policy may have changed, or 2FA been disabled, since the password was accepted
	if !gs.router.isPasswordLoginAllowed(u) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Password login is no longer available for this account; please sign in with a passkey",
		})
		return
	}

	if !validateTOTPCode(totpCode, u.TOTPSecret) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid authenticator code",
		})
		return
	}

	// The target was valid when the password was accepted, but the proxy rules
	// may have changed since
	target, err := gs.resolveRedirect(r, pending.RedirectTarget)
	if err != nil {
		writeInvalidRedirect(w)
		return
	}

	// TOTP is valid – create the gateway session exactly as handleLogin would.
	cookieDuration := gs.router.Options.CookieDuration
	if pending.RememberMe {
		cookieDuration = gs.router.Options.CookieDurationRememberMe
	}
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")

	sessionToken := gs.router.generateSessionToken()
	expiryTime := time.Now().Add(time.Duration(cookieDuration) * time.Second)
	gs.router.storeGatewaySession(sessionToken, &GatewaySession{
		Username:   u.Username,
		UserID:     u.ID,
		Expiry:     expiryTime,
		RememberMe: pending.RememberMe,
	})
	time.AfterFunc(time.Duration(cookieDuration)*time.Second, func() {
		gs.router.removeGatewaySession(sessionToken)
	})

	http.SetCookie(w, &http.Cookie{
		Name:     gs.router.Options.CookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   cookieDuration,
	})

	gs.writeLoginSuccess(w, u, target, pending.IsDirectLogin, pending.RememberMe)
}
