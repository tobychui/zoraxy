package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
	"imuslab.com/zoraxy/mod/info/logger"
)

func newTestAgent(t *testing.T) *AuthAgent {
	t.Helper()
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "sys.db"), dbinc.BackendBoltDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	log, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	return NewAuthenticationAgent("test", []byte("0123456789abcdef0123456789abcdef"), db, true, log, nil)
}

func TestRenameUser(t *testing.T) {
	a := newTestAgent(t)
	if err := a.CreateUserAccount("admin", "secret", "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateUserAccount("other", "otherpw", ""); err != nil {
		t.Fatal(err)
	}

	rejected := []string{"", "admin", "other", " bob", "bob ", "a/b", `a\b`, "a:b", "a\nb", "\xff", strings.Repeat("a", maxUsernameLength+1)}
	for _, name := range rejected {
		if err := a.RenameUser("admin", name); err == nil {
			t.Errorf("rename to %q should be rejected", name)
		}
	}
	if !a.ValidateUsernameAndPassword("admin", "secret") || !a.ValidateUsernameAndPassword("other", "otherpw") {
		t.Fatal("rejected renames must not change any account")
	}
	if err := a.RenameUser("nobody", "bob"); err == nil {
		t.Error("renaming a missing user should fail")
	}

	if err := a.RenameUser("admin", "bob"); err != nil {
		t.Fatal(err)
	}
	if a.UserExists("admin") || !a.ValidateUsernameAndPassword("bob", "secret") {
		t.Error("only the new username should be able to log in")
	}
	email := ""
	if err := a.Database.Read("auth", "email/bob", &email); err != nil || email != "admin@example.com" {
		t.Errorf("email not moved: %q, %v", email, err)
	}
	if a.Database.KeyExists("auth", "email/admin") {
		t.Error("old email record left behind")
	}
	if count := a.GetUserCounts(); count != 2 {
		t.Errorf("expected 2 users, got %d", count)
	}
}

func TestHandleChangeUsername(t *testing.T) {
	a := newTestAgent(t)
	if err := a.CreateUserAccount("admin", "secret", ""); err != nil {
		t.Fatal(err)
	}

	change := func(cookies []*http.Cookie, newUsername string, password string) *httptest.ResponseRecorder {
		form := url.Values{"newUsername": {newUsername}, "password": {password}}
		r := httptest.NewRequest(http.MethodPost, "/api/auth/changeUsername", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		a.HandleChangeUsername(w, r)
		return w
	}

	if w := change(nil, "bob", "secret"); w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without a session, got %d", w.Code)
	}

	login := httptest.NewRecorder()
	a.LoginUserByRequest(login, httptest.NewRequest(http.MethodPost, "/", nil), "admin", true)
	oldCookies := login.Result().Cookies()

	if w := change(oldCookies, "bob", "wrong"); !strings.Contains(w.Body.String(), "error") || !a.UserExists("admin") {
		t.Errorf("wrong password must be rejected, got %s", w.Body.String())
	}

	w := change(oldCookies, "bob", "secret")
	if strings.Contains(w.Body.String(), "error") {
		t.Fatal(w.Body.String())
	}
	newCookies := w.Result().Cookies()
	if len(newCookies) != 1 || newCookies[0].MaxAge != 3600*24*7 {
		t.Fatalf("session should be reissued with remember me kept, got %v", newCookies)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(newCookies[0])
	if name, err := a.GetUserName(httptest.NewRecorder(), r); err != nil || name != "bob" {
		t.Errorf("expected session of bob, got %q, %v", name, err)
	}

	if w := change(oldCookies, "eve", "secret"); !strings.Contains(w.Body.String(), "log in again") {
		t.Errorf("old session should be told to log in again, got %s", w.Body.String())
	}
}
