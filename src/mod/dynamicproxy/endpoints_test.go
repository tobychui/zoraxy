package dynamicproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy/errorpage"
)

// TestVirtualDirectoryEndpointHasSameTarget verifies the target-equality check used to decide
// whether a bulk apply/remove may treat an existing virtual directory as one it owns.
func TestVirtualDirectoryEndpointHasSameTarget(t *testing.T) {
	vdir := &VirtualDirectoryEndpoint{
		MatchingPath:        "/outpost.goauthentik.io",
		Domain:              "10.0.0.6:9000/outpost.goauthentik.io",
		RequireTLS:          false,
		SkipCertValidations: false,
	}

	if !vdir.HasSameTarget("10.0.0.6:9000/outpost.goauthentik.io", false, false) {
		t.Errorf("identical target should match")
	}
	if vdir.HasSameTarget("10.0.0.6:9000/other", false, false) {
		t.Errorf("different domain must not match")
	}
	if vdir.HasSameTarget("10.0.0.6:9000/outpost.goauthentik.io", true, false) {
		t.Errorf("different RequireTLS must not match")
	}
	if vdir.HasSameTarget("10.0.0.6:9000/outpost.goauthentik.io", false, true) {
		t.Errorf("different SkipCertValidations must not match")
	}
}

// TestClassifyBulkVdir verifies the per-host decision for both apply (ensure present) and remove
// (ensure absent), including that a differently-configured directory is always a conflict so it
// is never silently overwritten or deleted.
func TestClassifyBulkVdir(t *testing.T) {
	const domain = "10.0.0.6:9000/outpost.goauthentik.io"
	identical := &VirtualDirectoryEndpoint{MatchingPath: "/outpost.goauthentik.io", Domain: domain}
	customized := &VirtualDirectoryEndpoint{MatchingPath: "/outpost.goauthentik.io", Domain: "10.0.0.6:9000/something-else"}

	cases := []struct {
		name          string
		ensurePresent bool
		existing      *VirtualDirectoryEndpoint
		want          BulkVdirAction
	}{
		{"apply: missing -> create", true, nil, BulkVdirCreate},
		{"apply: identical -> skip", true, identical, BulkVdirSkip},
		{"apply: customized -> conflict", true, customized, BulkVdirConflict},
		{"remove: absent -> noop", false, nil, BulkVdirNoop},
		{"remove: identical -> remove", false, identical, BulkVdirRemove},
		{"remove: customized -> conflict", false, customized, BulkVdirConflict},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyBulkVdir(tc.ensurePresent, tc.existing, domain, false, false); got != tc.want {
				t.Errorf("ClassifyBulkVdir(ensurePresent=%v) = %q, want %q", tc.ensurePresent, got, tc.want)
			}
		})
	}
}

// TestVirtualDirectoryBlockAccess verifies a vdir in block access mode responds with the
// configured status code and status code template instead of proxying the request
func TestVirtualDirectoryBlockAccess(t *testing.T) {
	templateDir := t.TempDir()
	pages := errorpage.NewManager(&errorpage.Options{TemplateDir: templateDir})
	if err := pages.WriteTemplate("410.html", []byte("gone {{status_code}}"), false); err != nil {
		t.Fatal(err)
	}

	router := &Router{Option: &RouterOption{ErrorPageManager: pages}}
	endpoint := &ProxyEndpoint{
		DisableLogging:             true,
		DisableStatisticCollection: true,
		parent:                     router,
	}
	handler := &ProxyHandler{Parent: router}

	cases := []struct {
		statusCode   int
		expectedCode int
		expectedBody string
	}{
		{410, 410, "gone 410"},
		{0, 403, ""},   // Not set, default to 403 with built-in page
		{200, 403, ""}, // Not an error code, default to 403
	}
	for _, c := range cases {
		vdir := &VirtualDirectoryEndpoint{MatchingPath: "/blocked/", BlockAccess: true, BlockStatusCode: c.statusCode, parent: endpoint}
		req := httptest.NewRequest(http.MethodGet, "/blocked/secret", nil)
		rec := httptest.NewRecorder()
		handler.vdirRequest(rec, req, vdir)

		if rec.Code != c.expectedCode {
			t.Errorf("status code %d: expected response %d, got %d", c.statusCode, c.expectedCode, rec.Code)
		}
		if c.expectedBody != "" && rec.Body.String() != c.expectedBody {
			t.Errorf("status code %d: unexpected body %q", c.statusCode, rec.Body.String())
		}
	}

	// Blocked vdir must never be treated as the same target in bulk operations
	blocked := &VirtualDirectoryEndpoint{MatchingPath: "/x/", BlockAccess: true}
	if blocked.HasSameTarget("", false, false) {
		t.Errorf("blocked vdir must not match any proxy target")
	}
}

// TestVirtualDirectoryBlockAccessMatching verifies how block access and proxy rules are
// matched, and that the list order of the rules is respected
func TestVirtualDirectoryBlockAccessMatching(t *testing.T) {
	block := func(path string) *VirtualDirectoryEndpoint {
		return &VirtualDirectoryEndpoint{MatchingPath: path, BlockAccess: true}
	}
	proxy := func(path string) *VirtualDirectoryEndpoint {
		return &VirtualDirectoryEndpoint{MatchingPath: path, Domain: "127.0.0.1:8080"}
	}
	const hostUpstream = "" // No rule matched, the request goes to the host's own upstream

	cases := []struct {
		name  string
		rules []*VirtualDirectoryEndpoint
		want  map[string]string // request target -> matching path of the expected rule
	}{
		{"block folder", []*VirtualDirectoryEndpoint{block("/admin/")}, map[string]string{
			"/admin":                              "/admin/",
			"/admin/secret.txt":                   "/admin/",
			"/admin/secret.txt?a=b":               "/admin/",
			"http://app.test/admin/secret.txt":    "/admin/",
			"/%61dmin/secret.txt":                 "/admin/",
			"/admin%2fsecret.txt":                 "/admin/",
			"//admin/secret.txt":                  "/admin/",
			"/./admin/secret.txt":                 "/admin/",
			"/public/../admin/secret.txt":         "/admin/",
			"/ADMIN/secret.txt":                   "/admin/",
			"/%41dmin/secret.txt":                 "/admin/",
			"/public/index.html":                  hostUpstream,
			"/public/index.html?next=/admin/":     hostUpstream,
			"/administrator/index.html":           hostUpstream,
			"/public/admin/index.html":            hostUpstream,
			"http://app.test/public/index.html":   hostUpstream,
			"/%61dministrator/../public/page.txt": hostUpstream,
		}},
		{"block rule with capital letters", []*VirtualDirectoryEndpoint{block("/Admin/")}, map[string]string{
			"/admin/x": "/Admin/", "//Admin/x": "/Admin/",
		}},
		{"block without trailing slash", []*VirtualDirectoryEndpoint{block("/wp-login")}, map[string]string{
			"/wp-login.php": "/wp-login", "/wp-login%2ephp": "/wp-login", "//wp-login.php": "/wp-login", "/wp-content/a": hostUpstream,
		}},
		{"block everything", []*VirtualDirectoryEndpoint{block("/")}, map[string]string{
			"/": "/", "/a": "/", "http://app.test/a": "/", "http://app.test": "/",
		}},
		{"block rule with query", []*VirtualDirectoryEndpoint{block("/index.php?page=admin")}, map[string]string{
			"/index.php?page=admin": "/index.php?page=admin", "/index.php?page=home": hostUpstream, "/index.php": hostUpstream,
		}},
		{"proxied folder before the block", []*VirtualDirectoryEndpoint{proxy("/admin/public/"), block("/admin/")}, map[string]string{
			"/admin/public/a.txt":         "/admin/public/",
			"/admin/secret.txt":           "/admin/",
			"/%61dmin/public/a.txt":       "/admin/",
			"/admin/public/../secret.txt": "/admin/",
		}},
		{"block before the proxied folder", []*VirtualDirectoryEndpoint{block("/admin/"), proxy("/admin/public/")}, map[string]string{
			"/admin/public/a.txt": "/admin/",
		}},
		{"path resolved outside a proxied folder", []*VirtualDirectoryEndpoint{proxy("/app/"), block("/admin/")}, map[string]string{
			"/app/i.txt": "/app/", "/app/../admin/x": "/admin/", "/app/../other": "/app/",
		}},
		{"proxy rules keep matching the raw URI", []*VirtualDirectoryEndpoint{proxy("/api"), proxy("/find?q="), block("/")}, map[string]string{
			"/api/v1": "/api", "/api.json": "/api", "/API/v1": "/", "/find?q=1": "/find?q=",
		}},
		{"disabled rules are skipped", []*VirtualDirectoryEndpoint{
			{MatchingPath: "/admin/", BlockAccess: true, Disabled: true}, block("/admin/private/"),
		}, map[string]string{
			"/admin/x": hostUpstream, "/admin/private/x": "/admin/private/",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			endpoint := &ProxyEndpoint{VirtualDirectories: c.rules}
			for target, want := range c.want {
				got := hostUpstream
				if vdir := endpoint.GetVirtualDirectoryHandlerFromRequestURI(target); vdir != nil {
					got = vdir.MatchingPath
				}
				if got != want {
					t.Errorf("%s matched rule %q, want %q", target, got, want)
				}
			}
		})
	}
}
