package pathmatch

import (
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

/*
	pathmatch.go

	Shared request path matching for proxy path rules. Several rule types used to
	carry their own copy of this logic; they now share this one.
*/

// CleanRequestPath returns the decoded, lexically resolved path of a request
// target. The query string is dropped.
func CleanRequestPath(requestURI string) string {
	requestPath := requestURI
	if u, err := url.ParseRequestURI(requestURI); err == nil {
		requestPath = u.Path
	}
	return path.Clean("/" + requestPath)
}

func cleanPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return CleanRequestPath(prefix)
}

// RequestPathWithinPrefix reports whether requestURI falls within prefix, comparing resolved paths on segment boundaries. An empty or whitespace-only prefix never matches.
func RequestPathWithinPrefix(requestURI string, prefix string) bool {
	return requestPathWithinPrefix(requestURI, prefix, false)
}

// RequestPathWithinPrefixFold is RequestPathWithinPrefix with case-insensitive comparison.
func RequestPathWithinPrefixFold(requestURI string, prefix string) bool {
	return requestPathWithinPrefix(requestURI, prefix, true)
}

// RequestPathIsAmbiguous reports whether the path of requestURI holds constructs
// that common backends resolve differently from CleanRequestPath. The proxy
// forwards the raw target, so for such a request the path Zoraxy matched on is
// not necessarily the path the backend serves. Covered:
//   - path parameters on a dot segment, e.g. "/public/..;/admin". Tomcat, Jetty
//     and Spring strip ";..." from each segment and then resolve the "..".
//   - dot-only segments other than "." and "..", e.g. ".. " or "...", which
//     Windows backends trim to a dot segment.
//   - backslashes, raw or encoded as %5c, which IIS/ASP.NET and others treat as
//     a path separator.
//   - an encoded slash (%2f), which some backends decode after routing.
//   - an escape sequence left after decoding (double encoding, e.g. %252e),
//     which a backend that decodes twice turns into a path character.
//   - control characters (including NUL) and invalid UTF-8.
//   - a request target that does not parse.
//
// The prefix matchers do not call this themselves: Go, nginx and most other
// servers serve these paths literally, so it is an opt-in check for rules that
// front a backend which does not (see BasicAuthExceptionRule.RFC2396PathMatching).
func RequestPathIsAmbiguous(requestURI string) bool {
	u, err := url.ParseRequestURI(requestURI)
	if err != nil {
		return true
	}
	if strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return true
	}
	decoded := u.Path
	if !utf8.ValidString(decoded) {
		return true
	}
	for i := 0; i < len(decoded); i++ {
		c := decoded[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
		if c == '%' && i+2 < len(decoded) && isHex(decoded[i+1]) && isHex(decoded[i+2]) {
			return true
		}
	}
	for _, segment := range strings.Split(decoded, "/") {
		head, _, hasParam := strings.Cut(segment, ";")
		if head == "" || strings.Trim(head, ". ") != "" {
			// Not a dot segment in any backend's reading
			continue
		}
		if hasParam || (head != "." && head != "..") {
			return true
		}
	}
	return false
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func requestPathWithinPrefix(requestURI string, prefix string, ignoreCase bool) bool {
	cleanedPrefix := cleanPrefix(prefix)
	if cleanedPrefix == "" {
		return false
	}
	requestPath := CleanRequestPath(requestURI)
	if ignoreCase {
		// Fold both sides so the segment boundary check below stays case-insensitive
		requestPath = strings.ToLower(requestPath)
		cleanedPrefix = strings.ToLower(cleanedPrefix)
	}
	return requestPath == cleanedPrefix || strings.HasPrefix(requestPath, cleanedPrefix+"/")
}

// PrefixIsRoot reports whether prefix resolves to the site root.
func PrefixIsRoot(prefix string) bool {
	return cleanPrefix(prefix) == "/"
}

// RequestTarget returns the raw request target for r.
func RequestTarget(r *http.Request) string {
	if r == nil {
		return "/"
	}
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL != nil {
		return r.URL.RequestURI()
	}
	return "/"
}
