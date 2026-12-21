package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/auth/sso/forward"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbinc"
	"imuslab.com/zoraxy/mod/info/logger"
)

// newForwardAuthTestRouter returns a forward auth router whose auth server accepts everyone as alice
func newForwardAuthTestRouter(t *testing.T) *forward.AuthRouter {
	t.Helper()
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Remote-User", "alice")
		w.Header().Set("Remote-Groups", "users")
	}))
	t.Cleanup(authServer.Close)

	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "test.db"), dbinc.BackendBoltDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.NewTable(forward.DatabaseTable); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(forward.DatabaseTable, forward.DatabaseKeyAddress, authServer.URL); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(forward.DatabaseTable, forward.DatabaseKeyResponseHeaders, "Remote-User,Remote-Groups"); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(forward.DatabaseTable, forward.DatabaseKeyIgnoredPaths, "/open"); err != nil {
		t.Fatal(err)
	}

	log, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	return forward.NewAuthRouter(&forward.AuthRouterOptions{Logger: log, Database: db})
}

// expectIdentity checks every spelling of a header the upstream received carries the wanted value
func expectIdentity(t *testing.T, got http.Header, name string, want string) {
	t.Helper()
	fold := strings.NewReplacer("_", "-", ".", "-")
	found := false
	for key, values := range got {
		if !strings.EqualFold(fold.Replace(key), name) {
			continue
		}
		found = true
		for _, value := range values {
			if value != want {
				t.Errorf("upstream received %s = %q, want %q", key, value, want)
			}
		}
	}
	if found != (want != "") {
		t.Errorf("%s present = %v, want value %q", name, found, want)
	}
}

// A client must not be able to replace the identity set by an auth provider, neither with
// another spelling of the header nor by listing the genuine one in the Connection header
func TestClientCannotReplaceIdentityHeaders(t *testing.T) {
	forwardAuth := newForwardAuthTestRouter(t)
	basicEndpoint := newBasicAuthEndpoint()
	basicEndpoint.AuthenticationProvider.BasicAuthCredentials = []*BasicAuthCredentials{{Username: "alice", PasswordHash: auth.Hash("secret")}}

	spoofed := func(path string, spelling string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://host.example.com"+path, nil)
		r.SetBasicAuth("alice", "secret")
		r.Header["Remote"+spelling+"User"] = []string{"bob"}
		r.Header["Remote"+spelling+"Groups"] = []string{"admins"}
		r.Header["X-Remote"+spelling+"User"] = []string{"bob"}
		r.Header.Set("Connection", "Remote-User, Remote-Groups, X-Remote-User")
		return r
	}

	for _, spelling := range []string{"-", "_", "."} {
		t.Run("forward_auth"+spelling, func(t *testing.T) {
			r := spoofed("/admin", spelling)
			if err := forwardAuth.HandleAuthProviderRouting(httptest.NewRecorder(), r); err != nil {
				t.Fatal(err)
			}
			got := forwardRequest(t, newTestRateLimitRouter(t, false), r)
			expectIdentity(t, got, "Remote-User", "alice")
			expectIdentity(t, got, "Remote-Groups", "users")
		})
		t.Run("forward_auth_ignored_path"+spelling, func(t *testing.T) {
			r := spoofed("/open/page", spelling)
			if err := forwardAuth.HandleAuthProviderRouting(httptest.NewRecorder(), r); err != nil {
				t.Fatal(err)
			}
			got := forwardRequest(t, newTestRateLimitRouter(t, false), r)
			expectIdentity(t, got, "Remote-User", "")
			expectIdentity(t, got, "Remote-Groups", "")
		})
		t.Run("basic_auth"+spelling, func(t *testing.T) {
			r := spoofed("/admin", spelling)
			if err := handleBasicAuth(httptest.NewRecorder(), r, basicEndpoint); err != nil {
				t.Fatal(err)
			}
			got := forwardRequest(t, newTestRateLimitRouter(t, false), r)
			expectIdentity(t, got, "X-Remote-User", "alice")
		})
	}
}
