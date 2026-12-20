package zorxauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Redirect values that must never receive a session_id
var untrustedRedirects = []string{
	"https://evil.com/",
	"https://evil.com/.wellknown/zorxauth/session/set",
	"https://app-a.example.com.evil.com/",
	"https://app-a.example.com@evil.com/",
	"https://evil.com\\@app-a.example.com/",
	"https://app-a.example.com\\@evil.com/",
	"https://auth.example.com:9999/",
	"//evil.com/",
	"//app-a.example.com/",
	"/some/path",
	"app-a.example.com",
	"https:app-a.example.com",
	"ftp://app-a.example.com/",
	"javascript:alert(1)",
}

const testGatewayURL = "https://auth.example.com"

func postForm(handler http.HandlerFunc, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, testGatewayURL+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

// visitGateway opens the gateway page as the signed in user alice
func visitGateway(ar *AuthRouter, gs *GatewayServer, redirect string) *httptest.ResponseRecorder {
	ar.gatewaySessionStore.Store("g", &GatewaySession{Username: "alice", UserID: "alice-id", Expiry: time.Now().Add(time.Hour)})
	r := httptest.NewRequest(http.MethodGet, testGatewayURL+"/?redirect="+url.QueryEscape(redirect), nil)
	r.AddCookie(&http.Cookie{Name: ar.Options.CookieName, Value: "g"})
	w := httptest.NewRecorder()
	gs.handleAuthPage(w, r)
	return w
}

// updateAlice changes the stored record of the test user and gives it the password "secret"
func updateAlice(t *testing.T, ar *AuthRouter, change func(u *User)) {
	t.Helper()
	u := &User{ID: "alice-id", Username: "alice", PasswordHash: hashPassword("secret")}
	if change != nil {
		change(u)
	}
	if err := ar.Database.Write(DB_USERS_TABLE, ar.userDbKey("alice"), u); err != nil {
		t.Fatalf("unable to update test user: %v", err)
	}
}

type loginResponse struct {
	Success        bool   `json:"success"`
	SessionID      string `json:"sessionId"`
	RedirectTarget string `json:"redirectTarget"`
	SessionSetURL  string `json:"sessionSetURL"`
	TOTPToken      string `json:"totp_token"`
}

func decodeLogin(t *testing.T, w *httptest.ResponseRecorder) loginResponse {
	t.Helper()
	var response loginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("invalid response %q: %v", w.Body.String(), err)
	}
	return response
}

// assertRejected checks for a 400 that created neither a session_id nor a cookie
func assertRejected(t *testing.T, ar *AuthRouter, w *httptest.ResponseRecorder, redirect string) {
	t.Helper()
	if w.Code != http.StatusBadRequest {
		t.Errorf("redirect %q: status %d, want 400", redirect, w.Code)
	}
	if n := len(sessionIDs(&ar.sessionIdStore)); n != 0 {
		t.Errorf("redirect %q: %d session_id created, want none", redirect, n)
	}
	if w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
		t.Errorf("redirect %q: unexpected headers %v", redirect, w.Header())
	}
}

// assertSessionFor checks that the login response hands out a session_id bound to host
func assertSessionFor(t *testing.T, ar *AuthRouter, w *httptest.ResponseRecorder, host, sessionSetURL string) {
	t.Helper()
	response := decodeLogin(t, w)
	if w.Code != http.StatusOK || !response.Success || response.SessionSetURL != sessionSetURL {
		t.Fatalf("unexpected login response %d: %s", w.Code, w.Body.String())
	}
	stored, ok := ar.sessionIdStore.Load(response.SessionID)
	if !ok || stored.(*ValidationCodeSession).Host != host {
		t.Fatalf("session_id not bound to %s: %+v", host, stored)
	}
}

func TestAuthPageRejectsUntrustedRedirect(t *testing.T) {
	ar, gs := newTestGateway(t)
	for _, redirect := range untrustedRedirects {
		assertRejected(t, ar, visitGateway(ar, gs, redirect), redirect)
	}
}

func TestRedirectRejectedWithoutHostResolver(t *testing.T) {
	ar := newTestAuthRouter(t)
	if _, err := ar.resolveLoginTarget("https://app-a.example.com/", "auth.example.com"); err == nil {
		t.Fatalf("redirects must be rejected until a host resolver is set")
	}
}

func TestAuthPageBindsSessionToRedirectHost(t *testing.T) {
	ar, gs := newTestGateway(t)
	target := "https://APP-A.example.com:8443/path?a=1&b=2"
	w := visitGateway(ar, gs, target)
	location, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil {
		t.Fatalf("status %d, location %q", w.Code, w.Header().Get("Location"))
	}
	if location.Host != "APP-A.example.com:8443" || location.Path != ar.Options.SSOSessionSetURL || location.Query().Get("redirect") != target {
		t.Fatalf("unexpected location %s", location)
	}
	stored, ok := ar.sessionIdStore.Load(location.Query().Get("session_id"))
	if !ok || stored.(*ValidationCodeSession).Host != "app-a.example.com" {
		t.Fatalf("session_id not bound to the redirect host: %+v", stored)
	}
}

// A redirect back to the gateway needs no session_id, as the user is signed in there already
func TestRedirectToGatewayIssuesNoSessionID(t *testing.T) {
	ar, gs := newTestGateway(t)
	updateAlice(t, ar, nil)
	ar.Options.SSORedirectURL = "https://sso.example.com"

	for _, target := range []string{"https://auth.example.com/user", "https://auth.example.com:443/user", "https://sso.example.com/user"} {
		w := visitGateway(ar, gs, target)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != target {
			t.Errorf("auth page: status %d, location %q, want %q", w.Code, w.Header().Get("Location"), target)
		}

		w = postForm(gs.handleLogin, "/login", url.Values{"username": {"alice"}, "password": {"secret"}, "redirect": {target}})
		if got := decodeLogin(t, w); w.Code != http.StatusOK || got.RedirectTarget != target || got.SessionID != "" || got.SessionSetURL != "" {
			t.Errorf("login: unexpected response %d: %s", w.Code, w.Body.String())
		}
	}
	if n := len(sessionIDs(&ar.sessionIdStore)); n != 0 {
		t.Errorf("%d session_id created, want none", n)
	}
}

func TestAuthPageDefaultsToUserPortal(t *testing.T) {
	ar, gs := newTestGateway(t)
	if w := visitGateway(ar, gs, ""); w.Header().Get("Location") != "/user" {
		t.Fatalf("status %d, location %q, want /user", w.Code, w.Header().Get("Location"))
	}
}

func TestAuthPageStillEnforcesAllowedHosts(t *testing.T) {
	ar, gs := newTestGateway(t)
	updateAlice(t, ar, func(u *User) { u.AllowedHosts = []string{"app-a.example.com"} })
	if w := visitGateway(ar, gs, "https://app-b.example.com/"); w.Header().Get("Location") != "" || len(sessionIDs(&ar.sessionIdStore)) != 0 {
		t.Fatalf("user without access received a session_id: %v", w.Header())
	}
}

func TestLoginRedirectValidation(t *testing.T) {
	ar, gs := newTestGateway(t)
	updateAlice(t, ar, nil)
	login := func(redirect string) *httptest.ResponseRecorder {
		return postForm(gs.handleLogin, "/login", url.Values{"username": {"alice"}, "password": {"secret"}, "redirect": {redirect}})
	}

	for _, redirect := range append([]string{""}, untrustedRedirects...) {
		assertRejected(t, ar, login(redirect), redirect)
	}

	assertSessionFor(t, ar, login("https://app-a.example.com/x"), "app-a.example.com", "https://app-a.example.com/.wellknown/zorxauth/session/set")

	if got := decodeLogin(t, login("/")); !got.Success || got.RedirectTarget != "/user" || got.SessionID != "" {
		t.Fatalf("direct login: unexpected response %+v", got)
	}
}

func TestTOTPRedirectValidation(t *testing.T) {
	ar, gs := newTestGateway(t)
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "test", AccountName: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	updateAlice(t, ar, func(u *User) { u.Enable2FA, u.TOTPSecret = true, key.Secret() })
	login := func(redirect string) *httptest.ResponseRecorder {
		return postForm(gs.handleLogin, "/login", url.Values{"username": {"alice"}, "password": {"secret"}, "redirect": {redirect}})
	}
	verify := func(token string) *httptest.ResponseRecorder {
		code, _ := totp.GenerateCode(key.Secret(), time.Now())
		return postForm(gs.handleTOTPVerify, "/totp-verify", url.Values{"totp_token": {token}, "totp_code": {code}})
	}

	w := login("https://evil.com/")
	assertRejected(t, ar, w, "https://evil.com/")
	if n := len(sessionIDs(&ar.pendingTOTPSessions)); n != 0 {
		t.Fatalf("%d pending TOTP sessions created for an untrusted redirect", n)
	}

	token := decodeLogin(t, login("https://app-a.example.com/")).TOTPToken
	assertSessionFor(t, ar, verify(token), "app-a.example.com", "https://app-a.example.com/.wellknown/zorxauth/session/set")

	if got := decodeLogin(t, verify(decodeLogin(t, login("/")).TOTPToken)); !got.Success || got.RedirectTarget != "/user" {
		t.Fatalf("direct login: unexpected response %+v", got)
	}

	// The proxy rule is removed between the password and the TOTP step
	token = decodeLogin(t, login("https://app-b.example.com/")).TOTPToken
	ar.SetHostResolver(func(string) bool { return false })
	ar.sessionIdStore.Clear()
	assertRejected(t, ar, verify(token), "https://app-b.example.com/")
}

// passkeyLogin runs a full passkey login with a software authenticator
func passkeyLogin(t *testing.T, gs *GatewayServer, key *ecdsa.PrivateKey, redirect string) *httptest.ResponseRecorder {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString

	var begin struct {
		Token   string `json:"token"`
		Options struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	w := postForm(gs.handlePasskeyAuthBegin, "/passkey/auth/begin", url.Values{"redirect": {redirect}})
	if err := json.Unmarshal(w.Body.Bytes(), &begin); err != nil || begin.Token == "" {
		t.Fatalf("passkey begin failed: %s", w.Body.String())
	}

	clientData, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": begin.Options.PublicKey.Challenge, "origin": testGatewayURL})
	rpIDHash := sha256.Sum256([]byte("auth.example.com"))
	authData := append(rpIDHash[:], 0x05, 0, 0, 0, 1) // user present and verified, sign count 1
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]interface{}{
		"id": b64([]byte("cred")), "rawId": b64([]byte("cred")), "type": "public-key",
		"response": map[string]string{
			"authenticatorData": b64(authData), "clientDataJSON": b64(clientData),
			"signature": b64(signature), "userHandle": b64([]byte("alice-id")),
		},
	})

	r := httptest.NewRequest(http.MethodPost, testGatewayURL+"/passkey/auth/complete?token="+begin.Token, strings.NewReader(string(body)))
	w = httptest.NewRecorder()
	gs.handlePasskeyAuthComplete(w, r)
	return w
}

func TestPasskeyRedirectValidation(t *testing.T) {
	ar, gs := newTestGateway(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// COSE ES256 key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
	setAllowedHosts := func(hosts ...string) {
		updateAlice(t, ar, func(u *User) {
			u.AllowedHosts = hosts
			u.PasskeyCredentials = []PasskeyCredential{{ID: []byte("cred"), PublicKey: cose}}
		})
	}
	setAllowedHosts()

	for _, redirect := range append([]string{""}, untrustedRedirects...) {
		assertRejected(t, ar, passkeyLogin(t, gs, key, redirect), redirect)
	}

	assertSessionFor(t, ar, passkeyLogin(t, gs, key, "https://app-a.example.com/"), "app-a.example.com", "https://app-a.example.com/.wellknown/zorxauth/session/set")

	setAllowedHosts("app-a.example.com")
	if w := passkeyLogin(t, gs, key, "https://app-b.example.com/"); w.Code != http.StatusForbidden {
		t.Errorf("host outside of AllowedHosts: status %d, want 403", w.Code)
	}
	if got := decodeLogin(t, passkeyLogin(t, gs, key, "/")); !got.Success || got.RedirectTarget != "/user" || got.SessionID != "" {
		t.Errorf("direct login: unexpected response %+v", got)
	}
}

// redeem calls the session set endpoint on host and returns the response
func redeem(ar *AuthRouter, host, code, redirect string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://"+host+ar.Options.SSOSessionSetURL+
		"?session_id="+code+"&redirect="+url.QueryEscape(redirect), nil)
	w := httptest.NewRecorder()
	_ = ar.HandleAuthRouting(w, r)
	return w
}

func TestSessionIDOnlyRedeemableOnItsHost(t *testing.T) {
	ar, _ := newTestGateway(t)
	alice, _ := ar.getUserByUsername("alice")

	code := ar.generateValidationCodeForUser(alice, "app-a.example.com")
	if w := redeem(ar, "app-b.example.com", code, "/"); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("token for host A accepted on host B: %d %v", w.Code, w.Header())
	}
	if n := len(sessionIDs(&ar.cookieIdStore)); n != 0 {
		t.Fatalf("%d browser sessions created by a rejected token", n)
	}
	// The failed attempt burned the token
	if w := redeem(ar, "app-a.example.com", code, "/"); w.Code != http.StatusUnauthorized {
		t.Fatalf("token still usable after a host mismatch: %d", w.Code)
	}

	// Port and letter case of the host do not matter
	code = ar.generateValidationCodeForUser(alice, "app-a.example.com")
	if w := redeem(ar, "APP-A.example.com:8443", code, "/"); w.Code != http.StatusSeeOther {
		t.Fatalf("token rejected on its own host: %d", w.Code)
	}
}

func TestCallbackRedirectStaysOnHost(t *testing.T) {
	ar, _ := newTestGateway(t)
	alice, _ := ar.getUserByUsername("alice")
	for redirect, want := range map[string]string{
		"/some/path":                          "/some/path",
		"/some/path?next=https://evil.com/\\": "/some/path?next=https://evil.com/\\",
		"https://app-a.example.com/x?y=1#z":   "https://app-a.example.com/x?y=1#z",
		"https://APP-A.example.com:8443/":     "https://APP-A.example.com:8443/",
		"":                                    "/",
		"https://evil.com":                    "/",
		"//evil.com":                          "/",
		"///evil.com":                         "/",
		"/\\evil.com":                         "/",
		"/./\\evil.com":                       "/",
		"/x/../\\evil.com":                    "/",
		"/\t/evil.com":                        "/",
		"\\\\evil.com":                        "/",
		"https:evil.com":                      "/",
		"https:/evil.com":                     "/",
		"https://app-a.example.com@evil.com":  "/",
		"https://app-a.example.com.evil.com":  "/",
		"https://app-b.example.com/":          "/",
		"javascript:alert(1)":                 "/",
		"some/path":                           "/",
	} {
		code := ar.generateValidationCodeForUser(alice, "app-a.example.com")
		w := redeem(ar, "app-a.example.com", code, redirect)
		if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || got != want {
			t.Errorf("redirect %q: status %d, location %q, want %q", redirect, w.Code, got, want)
		}
	}
}

func TestBrowserSessionOnlyValidOnItsHost(t *testing.T) {
	ar, _ := newTestGateway(t)
	ar.Options.SSORedirectURL = testGatewayURL
	alice, _ := ar.getUserByUsername("alice")
	code := ar.generateValidationCodeForUser(alice, "app-a.example.com")
	cookie := redeem(ar, "app-a.example.com", code, "/").Result().Cookies()[0]

	visit := func(host string) (*httptest.ResponseRecorder, error) {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		return w, ar.HandleAuthRouting(w, r)
	}

	if w, err := visit("app-b.example.com"); err == nil || w.Code != http.StatusTemporaryRedirect {
		t.Errorf("cookie of host A accepted on host B: status %d, err %v", w.Code, err)
	}
	for _, host := range []string{"app-a.example.com", "App-A.example.com:8443"} {
		if _, err := visit(host); err != nil {
			t.Errorf("cookie rejected on its own host %s: %v", host, err)
		}
	}
}

func TestPersistedBrowserSessionsWithoutHostAreDiscarded(t *testing.T) {
	ar := newTestAuthRouter(t)
	user := mustCreateUser(t, ar, "erin")
	key := DB_BROWSER_SESSION_KEY_PREFIX + "unbound"
	_ = ar.Database.Write(DB_BROWSER_SESSIONS_TABLE, key, &BrowserSession{Username: "erin", UserID: user.ID, Expiry: time.Now().Add(time.Hour)})

	ar.loadBrowserSessions()

	if _, ok := ar.cookieIdStore.Load("unbound"); ok || ar.Database.KeyExists(DB_BROWSER_SESSIONS_TABLE, key) {
		t.Errorf("browser session without a host was kept")
	}
}
