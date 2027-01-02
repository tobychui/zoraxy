package forward

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A forward auth server redirects the user back to the URL it was told about after the login. When the URL it was
// told about has lost its query string, a deep link such as /?action=stream comes back as /.
func newTestRequest(t *testing.T, target string) *http.Request {
	t.Helper()

	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("unable to parse %q: %v", target, err)
	}

	return &http.Request{
		Method:     http.MethodGet,
		Host:       "app.example.net",
		URL:        u,
		RemoteAddr: "10.0.0.1:54321",
		Header:     http.Header{},
	}
}

func TestRSetXForwardedHeadersKeepsQueryString(t *testing.T) {
	testCases := []struct {
		name     string
		target   string
		expected string
	}{
		{"ShouldHandleRootWithoutQuery", "/", "/"},
		{"ShouldHandlePathWithoutQuery", "/a/b", "/a/b"},
		{"ShouldKeepQueryOnRoot", "/?action=stream", "/?action=stream"},
		{"ShouldKeepQueryOnPath", "/a/b?probe=2489&x=1", "/a/b?probe=2489&x=1"},
		{"ShouldKeepEncodedQuery", "/a?next=%2Fb%3Fc%3Dd", "/a?next=%2Fb%3Fc%3Dd"},
		{"ShouldKeepEncodedPath", "/a%20b?x=1", "/a%20b?x=1"},
		{"ShouldKeepEncodedSlashInPath", "/a%2Fb?x=1", "/a%2Fb?x=1"},
		{"ShouldKeepBareQuestionMark", "/a?", "/a?"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRequest(t, tc.target)
			req := &http.Request{Header: http.Header{}}

			rSetXForwardedHeaders(r, req)

			assert.Equal(t, tc.expected, req.Header.Get(HeaderXForwardedURI))
			assert.Equal(t, "app.example.net", req.Header.Get(HeaderXForwardedHost))
			assert.Equal(t, "http", req.Header.Get(HeaderXForwardedProto))
			assert.Equal(t, http.MethodGet, req.Header.Get(HeaderXForwardedMethod))
			assert.Equal(t, "10.0.0.1", req.Header.Get(HeaderXForwardedFor))
		})
	}
}

func TestRSetXOriginalHeadersKeepsQueryString(t *testing.T) {
	testCases := []struct {
		name     string
		target   string
		expected string
	}{
		{"ShouldHandleRootWithoutQuery", "/", "http://app.example.net/"},
		{"ShouldHandlePathWithoutQuery", "/a/b", "http://app.example.net/a/b"},
		{"ShouldKeepQueryOnRoot", "/?action=stream", "http://app.example.net/?action=stream"},
		{"ShouldKeepQueryOnPath", "/a/b?probe=2489&x=1", "http://app.example.net/a/b?probe=2489&x=1"},
		{"ShouldKeepEncodedQuery", "/a?next=%2Fb%3Fc%3Dd", "http://app.example.net/a?next=%2Fb%3Fc%3Dd"},
		{"ShouldKeepEncodedPath", "/a%20b?x=1", "http://app.example.net/a%20b?x=1"},
		{"ShouldKeepEncodedSlashInPath", "/a%2Fb?x=1", "http://app.example.net/a%2Fb?x=1"},
		{"ShouldKeepBareQuestionMark", "/a?", "http://app.example.net/a?"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRequest(t, tc.target)
			req := &http.Request{Header: http.Header{}}

			rSetXOriginalHeaders(r, req)

			assert.Equal(t, tc.expected, req.Header.Get(HeaderXOriginalURL))
			assert.Equal(t, http.MethodGet, req.Header.Get(HeaderXOriginalMethod))
			assert.Equal(t, "10.0.0.1", req.Header.Get(HeaderXOriginalIP))
		})
	}
}
