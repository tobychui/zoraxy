package zorxauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

const testTOTPSecret = "JBSWY3DPEHPK3PXP"

// newPolicyTestGateway returns a gateway without the failed login delay and with a settings table
func newPolicyTestGateway(t *testing.T) (*AuthRouter, *GatewayServer) {
	t.Helper()
	ar, gs := newTestGateway(t)
	ar.Options.UseExpotentialBackoff = false
	if err := ar.Database.NewTable(DB_NAME); err != nil {
		t.Fatalf("failed to create settings table: %v", err)
	}
	return ar, gs
}

func withPasskeys(ids ...string) func(u *User) {
	return func(u *User) {
		for _, id := range ids {
			u.PasskeyCredentials = append(u.PasskeyCredentials, PasskeyCredential{ID: []byte(id), PublicKey: []byte("key-" + id), Name: id})
		}
	}
}

func passwordLogin(gs *GatewayServer, username, password string) *httptest.ResponseRecorder {
	return postForm(gs.handleLogin, "/login", url.Values{"username": {username}, "password": {password}, "redirect": {"/"}})
}

func mustGetAlice(t *testing.T, ar *AuthRouter) *User {
	t.Helper()
	u, err := ar.getUserByUsername("alice")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPasswordLoginPolicy(t *testing.T) {
	tests := []struct {
		name            string
		global, user    string
		passkey, twoFA  bool
		login, needTOTP bool
	}{
		{"default", "", "", true, false, true, false},
		{"allow", "allow", "", true, false, true, false},
		{"passkey only", "passkey_only", "", true, false, false, false},
		{"passkey only with 2FA", "passkey_only", "", true, true, false, false},
		{"passkey only without a passkey", "passkey_only", "", false, false, true, false},
		{"totp", "totp", "", true, true, true, true},
		{"totp without 2FA", "totp", "", true, false, false, false},
		{"totp without a passkey", "totp", "", false, false, true, false},
		{"user is stricter", "allow", "passkey_only", true, false, false, false},
		{"user is exempted", "passkey_only", "allow", true, false, true, false},
		{"user is stricter without a passkey", "allow", "passkey_only", false, false, true, false},
		{"unknown policy fails closed", "bogus", "", true, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ar, gs := newPolicyTestGateway(t)
			ar.Options.PasswordLoginPolicy = tt.global
			updateAlice(t, ar, func(u *User) {
				u.Email = "alice@example.com"
				u.PasswordLoginPolicy = tt.user
				if tt.passkey {
					withPasskeys("cred")(u)
				}
				if tt.twoFA {
					u.Enable2FA, u.TOTPSecret = true, testTOTPSecret
				}
			})

			for _, identifier := range []string{"alice", "ALICE", "alice@example.com"} {
				w := passwordLogin(gs, identifier, "secret")
				got := decodeLogin(t, w)
				if !tt.login {
					if w.Code != http.StatusUnauthorized || got.Success || got.TOTPToken != "" || len(w.Result().Cookies()) != 0 {
						t.Errorf("%s: password login was not blocked: %d %s", identifier, w.Code, w.Body.String())
					}
					continue
				}
				if w.Code != http.StatusOK || got.Success == tt.needTOTP || (got.TOTPToken != "") != tt.needTOTP {
					t.Errorf("%s: unexpected response: %d %s", identifier, w.Code, w.Body.String())
				}
			}
		})
	}
}

// The response must not tell whether the password was right or the account exists
func TestBlockedPasswordLoginIsIndistinguishable(t *testing.T) {
	ar, gs := newPolicyTestGateway(t)
	ar.Options.PasswordLoginPolicy = PasswordPolicyPasskeyOnly
	updateAlice(t, ar, withPasskeys("cred"))

	blocked := passwordLogin(gs, "alice", "secret")
	for _, other := range []*httptest.ResponseRecorder{passwordLogin(gs, "alice", "wrong"), passwordLogin(gs, "nobody", "secret")} {
		if blocked.Code != other.Code || blocked.Body.String() != other.Body.String() {
			t.Errorf("blocked login %d %s differs from failed login %d %s", blocked.Code, blocked.Body, other.Code, other.Body)
		}
	}
}

func TestTOTPStepEnforcesPolicyChange(t *testing.T) {
	ar, gs := newPolicyTestGateway(t)
	ar.Options.PasswordLoginPolicy = PasswordPolicyRequireTOTP
	updateAlice(t, ar, func(u *User) {
		withPasskeys("cred")(u)
		u.Enable2FA, u.TOTPSecret = true, testTOTPSecret
	})
	verify := func(token string) *httptest.ResponseRecorder {
		code, _ := totp.GenerateCode(testTOTPSecret, time.Now())
		return postForm(gs.handleTOTPVerify, "/totp-verify", url.Values{"totp_token": {token}, "totp_code": {code}})
	}

	if got := decodeLogin(t, verify(decodeLogin(t, passwordLogin(gs, "alice", "secret")).TOTPToken)); !got.Success {
		t.Fatalf("password with TOTP code was rejected")
	}

	token := decodeLogin(t, passwordLogin(gs, "alice", "secret")).TOTPToken
	ar.Options.PasswordLoginPolicy = PasswordPolicyPasskeyOnly
	if w := verify(token); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Errorf("TOTP step ignored the policy change: %d %s", w.Code, w.Body.String())
	}
}

func TestPasskeyLoginWorksWithPasskeyOnlyPolicy(t *testing.T) {
	ar, gs := newPolicyTestGateway(t)
	ar.Options.PasswordLoginPolicy = PasswordPolicyPasskeyOnly
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
	updateAlice(t, ar, func(u *User) {
		u.PasskeyCredentials = []PasskeyCredential{{ID: []byte("cred"), PublicKey: cose}}
	})

	if got := decodeLogin(t, passkeyLogin(t, gs, key, "/")); !got.Success {
		t.Errorf("passkey login was rejected")
	}
}

func TestAdminPasskeyRemovalRestoresPasswordLogin(t *testing.T) {
	ar, gs := newPolicyTestGateway(t)
	ar.Options.PasswordLoginPolicy = PasswordPolicyPasskeyOnly
	updateAlice(t, ar, withPasskeys("one", "two", "three"))
	remove := func(form url.Values) string {
		return postForm(ar.HandleUserPasskeyRemove, "/", form).Body.String()
	}
	id := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

	// Incomplete or invalid requests must not remove anything
	for _, form := range []url.Values{
		{"username": {"alice"}},
		{"username": {"alice"}, "all": {"false"}},
		{"username": {"alice"}, "id": {id("unknown")}},
		{"username": {"alice"}, "id": {"!"}},
		{"username": {"nobody"}, "all": {"true"}},
	} {
		if body := remove(form); body == `"OK"` {
			t.Errorf("%v: expected an error", form)
		}
	}
	if n := len(mustGetAlice(t, ar).PasskeyCredentials); n != 3 {
		t.Fatalf("%d passkeys left after invalid requests, want 3", n)
	}

	loginSessions(ar, mustGetAlice(t, ar), "b", "g")
	if body := remove(url.Values{"username": {"alice"}, "id": {id("two")}}); body != `"OK"` {
		t.Fatalf("remove one: %s", body)
	}
	if left := mustGetAlice(t, ar).PasskeyCredentials; len(left) != 2 || left[0].Name != "one" || left[1].Name != "three" {
		t.Errorf("wrong passkeys left: %+v", left)
	}
	if len(sessionIDs(&ar.cookieIdStore)) != 0 || len(sessionIDs(&ar.gatewaySessionStore)) != 0 {
		t.Errorf("sessions survived the passkey removal")
	}
	if got := decodeLogin(t, passwordLogin(gs, "alice", "secret")); got.Success {
		t.Errorf("password login allowed while passkeys are left")
	}

	if body := remove(url.Values{"username": {"alice"}, "all": {"true"}}); body != `"OK"` {
		t.Fatalf("remove all: %s", body)
	}
	if got := decodeLogin(t, passwordLogin(gs, "alice", "secret")); !got.Success {
		t.Errorf("password login still blocked after all passkeys were removed")
	}
}

func TestAdminPasskeyListHidesKeyMaterial(t *testing.T) {
	ar, _ := newPolicyTestGateway(t)
	updateAlice(t, ar, withPasskeys("one"))
	w := httptest.NewRecorder()
	ar.HandleUserPasskeyList(w, httptest.NewRequest(http.MethodGet, "/?username=alice", nil))

	var list []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0]["name"] != "one" {
		t.Fatalf("unexpected list: %s", w.Body.String())
	}
	if _, found := list[0]["publicKey"]; found {
		t.Errorf("list contains the public key")
	}
}

func TestPasswordPolicySettings(t *testing.T) {
	ar, _ := newPolicyTestGateway(t)
	save := func(form url.Values) string {
		form.Set("ssoRedirectURL", "https://auth.example.com")
		return postForm(ar.HandleAuthProviderSettings, "/", form).Body.String()
	}

	if body := save(url.Values{"passwordLoginPolicy": {"passkey_only"}}); body != `"OK"` {
		t.Fatalf("save: %s", body)
	}
	for _, invalid := range []string{"", "bogus"} {
		if body := save(url.Values{"passwordLoginPolicy": {invalid}}); body == `"OK"` {
			t.Errorf("global policy %q was accepted", invalid)
		}
	}
	// A client that does not know the setting must not reset it
	if body := save(url.Values{}); body != `"OK"` {
		t.Fatalf("save without policy: %s", body)
	}
	stored := AuthRouterOptions{}
	if err := ar.Database.Read(DB_NAME, "options", &stored); err != nil || stored.PasswordLoginPolicy != PasswordPolicyPasskeyOnly {
		t.Errorf("stored policy = %q (%v), want passkey_only", stored.PasswordLoginPolicy, err)
	}

	update := func(form url.Values) string {
		form.Set("username", "alice")
		return postForm(ar.HandleUserUpdate, "/", form).Body.String()
	}
	if body := update(url.Values{"passwordLoginPolicy": {"allow"}}); body != `"OK"` {
		t.Fatalf("user update: %s", body)
	}
	if body := update(url.Values{"passwordLoginPolicy": {"bogus"}}); body == `"OK"` {
		t.Errorf("invalid user policy was accepted")
	}
	update(url.Values{"email": {"alice@example.com"}})
	if got := mustGetAlice(t, ar).PasswordLoginPolicy; got != PasswordPolicyAllow {
		t.Errorf("user policy = %q, want allow", got)
	}
	update(url.Values{"passwordLoginPolicy": {""}})
	if got := mustGetAlice(t, ar).PasswordLoginPolicy; got != PasswordPolicyInherit {
		t.Errorf("user policy = %q, want inherit", got)
	}
}
