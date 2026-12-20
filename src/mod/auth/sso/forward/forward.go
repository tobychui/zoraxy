package forward

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/utils"
)

type AuthRouterOptions struct {
	// Address of the forward auth endpoint.
	Address string

	// ResponseHeaders is a list of headers to be copied from the response if provided by the forward auth endpoint to
	// the request.
	ResponseHeaders []string

	// ResponseClientHeaders is a list of headers to be copied from the response if provided by the forward auth
	// endpoint to the response to the client.
	ResponseClientHeaders []string

	// RequestHeaders is a list of headers to be copied from the request to the authorization server. If empty all
	// headers are copied.
	RequestHeaders []string

	// RequestIncludedCookies is a list of cookie keys that if defined will be the only cookies sent in the request to
	// the authorization server.
	RequestIncludedCookies []string

	// RequestExcludedCookies is a list of cookie keys that should be removed from every request sent to the upstream.
	RequestExcludedCookies []string

	// RequestIncludeBody enables copying the request body to the request to the authorization server.
	RequestIncludeBody bool

	// UseXOriginalHeaders is a boolean that determines if the X-Original-* headers should be used instead of the
	// X-Forwarded-* headers.
	UseXOriginalHeaders bool

	// IgnoredPaths is a list of request path prefixes that bypass forward auth entirely. Any
	// request whose (normalized) path falls within one of these prefixes is served WITHOUT
	// authentication. Used for auth callback subpaths that must not be gated, e.g. Authentik's
	// /outpost.goauthentik.io in single-application mode. Matching is hardened against traversal.
	IgnoredPaths []string

	Logger   *logger.Logger
	Database *database.Database
}

type AuthRouter struct {
	client  *http.Client
	options *AuthRouterOptions
}

// NewAuthRouter creates a new AuthRouter object
func NewAuthRouter(options *AuthRouterOptions) *AuthRouter {
	if err := options.Database.NewTable(DatabaseTable); err != nil {
		options.Logger.PrintAndLog(LogTitle, "Failed to create forward auth table", err)
	}

	// Read settings from database if available.
	readSetting := func(key string, value interface{}) {
		if err := options.Database.Read(DatabaseTable, key, value); err != nil {
			options.Logger.PrintAndLog(LogTitle, "Failed to read "+key+" from database", err)
		}
	}
	readSetting(DatabaseKeyAddress, &options.Address)

	responseHeaders, responseClientHeaders, requestHeaders, requestIncludedCookies, requestExcludedCookies := "", "", "", "", ""
	ignoredPaths := ""

	readSetting(DatabaseKeyResponseHeaders, &responseHeaders)
	readSetting(DatabaseKeyResponseClientHeaders, &responseClientHeaders)
	readSetting(DatabaseKeyRequestHeaders, &requestHeaders)
	readSetting(DatabaseKeyRequestIncludedCookies, &requestIncludedCookies)
	readSetting(DatabaseKeyRequestExcludedCookies, &requestExcludedCookies)
	readSetting(DatabaseKeyRequestIncludeBody, &options.RequestIncludeBody)
	readSetting(DatabaseKeyUseXOriginalHeaders, &options.UseXOriginalHeaders)
	readSetting(DatabaseKeyIgnoredPaths, &ignoredPaths)

	options.ResponseHeaders = cleanSplit(responseHeaders)
	options.ResponseClientHeaders = cleanSplit(responseClientHeaders)
	options.RequestHeaders = cleanSplit(requestHeaders)
	options.RequestIncludedCookies = cleanSplit(requestIncludedCookies)
	options.RequestExcludedCookies = cleanSplit(requestExcludedCookies)
	options.IgnoredPaths = cleanSplit(ignoredPaths)

	r := &AuthRouter{
		client: &http.Client{
			CheckRedirect: func(r *http.Request, via []*http.Request) (err error) {
				return http.ErrUseLastResponse
			},
		},
		options: options,
	}

	r.logOptions()

	return r
}

// HandleAPIOptions is the internal handler for setting the options.
func (ar *AuthRouter) HandleAPIOptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ar.handleOptionsGET(w, r)
	case http.MethodPost:
		ar.handleOptionsPOST(w, r)
	case http.MethodDelete:
		ar.handleOptionsDelete(w, r)
	default:
		ar.handleOptionsMethodNotAllowed(w, r)
	}
}

func (ar *AuthRouter) handleOptionsGET(w http.ResponseWriter, r *http.Request) {
	js, _ := json.Marshal(map[string]any{
		DatabaseKeyAddress:                ar.options.Address,
		DatabaseKeyResponseHeaders:        ar.options.ResponseHeaders,
		DatabaseKeyResponseClientHeaders:  ar.options.ResponseClientHeaders,
		DatabaseKeyRequestHeaders:         ar.options.RequestHeaders,
		DatabaseKeyRequestIncludedCookies: ar.options.RequestIncludedCookies,
		DatabaseKeyRequestExcludedCookies: ar.options.RequestExcludedCookies,
		DatabaseKeyRequestIncludeBody:     ar.options.RequestIncludeBody,
		DatabaseKeyUseXOriginalHeaders:    ar.options.UseXOriginalHeaders,
		DatabaseKeyIgnoredPaths:           ar.options.IgnoredPaths,
	})

	utils.SendJSONResponse(w, string(js))
}

func (ar *AuthRouter) handleOptionsPOST(w http.ResponseWriter, r *http.Request) {
	// Update the settings
	address, err := utils.PostPara(r, DatabaseKeyAddress)
	if err != nil {
		utils.SendErrorResponse(w, "address not found")

		return
	}

	// These are optional fields and can be empty strings.
	responseHeaders, _ := utils.PostPara(r, DatabaseKeyResponseHeaders)
	responseClientHeaders, _ := utils.PostPara(r, DatabaseKeyResponseClientHeaders)
	requestHeaders, _ := utils.PostPara(r, DatabaseKeyRequestHeaders)
	requestIncludedCookies, _ := utils.PostPara(r, DatabaseKeyRequestIncludedCookies)
	requestExcludedCookies, _ := utils.PostPara(r, DatabaseKeyRequestExcludedCookies)
	requestIncludeBody, _ := utils.PostBool(r, DatabaseKeyRequestIncludeBody)
	useXOriginalHeaders, _ := utils.PostBool(r, DatabaseKeyUseXOriginalHeaders)
	ignoredPaths, _ := utils.PostPara(r, DatabaseKeyIgnoredPaths)

	// Write changes to runtime
	ar.options.Address = address
	ar.options.ResponseHeaders = cleanSplit(responseHeaders)
	ar.options.ResponseClientHeaders = cleanSplit(responseClientHeaders)
	ar.options.RequestHeaders = cleanSplit(requestHeaders)
	ar.options.RequestIncludedCookies = cleanSplit(requestIncludedCookies)
	ar.options.RequestExcludedCookies = cleanSplit(requestExcludedCookies)
	ar.options.RequestIncludeBody = requestIncludeBody
	ar.options.UseXOriginalHeaders = useXOriginalHeaders
	ar.options.IgnoredPaths = cleanSplit(ignoredPaths)

	// Write changes to database
	writeSetting := func(key string, value interface{}) {
		if err := ar.options.Database.Write(DatabaseTable, key, value); err != nil {
			ar.options.Logger.PrintAndLog(LogTitle, "Failed to write "+key+" to database", err)
		}
	}
	writeSetting(DatabaseKeyAddress, address)
	writeSetting(DatabaseKeyResponseHeaders, responseHeaders)
	writeSetting(DatabaseKeyResponseClientHeaders, responseClientHeaders)
	writeSetting(DatabaseKeyRequestHeaders, requestHeaders)
	writeSetting(DatabaseKeyRequestIncludedCookies, requestIncludedCookies)
	writeSetting(DatabaseKeyRequestExcludedCookies, requestExcludedCookies)
	writeSetting(DatabaseKeyRequestIncludeBody, ar.options.RequestIncludeBody)
	writeSetting(DatabaseKeyUseXOriginalHeaders, ar.options.UseXOriginalHeaders)
	writeSetting(DatabaseKeyIgnoredPaths, ignoredPaths)

	ar.logOptions()

	utils.SendOK(w)
}

func (ar *AuthRouter) handleOptionsDelete(w http.ResponseWriter, r *http.Request) {
	ar.options.Address = ""
	ar.options.ResponseHeaders = nil
	ar.options.ResponseClientHeaders = nil
	ar.options.RequestHeaders = nil
	ar.options.RequestIncludedCookies = nil
	ar.options.RequestExcludedCookies = nil
	ar.options.RequestIncludeBody = false
	ar.options.UseXOriginalHeaders = false
	ar.options.IgnoredPaths = nil

	deleteSetting := func(key string) {
		if err := ar.options.Database.Delete(DatabaseTable, key); err != nil {
			ar.options.Logger.PrintAndLog(LogTitle, "Failed to delete "+key+" from database", err)
		}
	}
	deleteSetting(DatabaseKeyAddress)
	deleteSetting(DatabaseKeyResponseHeaders)
	deleteSetting(DatabaseKeyResponseClientHeaders)
	deleteSetting(DatabaseKeyRequestHeaders)
	deleteSetting(DatabaseKeyRequestIncludedCookies)
	deleteSetting(DatabaseKeyRequestExcludedCookies)
	deleteSetting(DatabaseKeyRequestIncludeBody)
	deleteSetting(DatabaseKeyUseXOriginalHeaders)
	deleteSetting(DatabaseKeyIgnoredPaths)

	utils.SendOK(w)
}

func (ar *AuthRouter) handleOptionsMethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
}

// HandleAuthProviderRouting is the internal handler for Forward Auth authentication.
func (ar *AuthRouter) HandleAuthProviderRouting(w http.ResponseWriter, r *http.Request) error {
	// Skip forward auth for SSO-ignored paths. These paths are served WITHOUT authentication
	// (e.g. an auth provider callback subpath that must reach its own handler), so matching is
	// hardened against path traversal / boundary tricks (see IsIgnoredPath).
	if ar.IsIgnoredPath(r.RequestURI) {
		ar.ClearResponseHeaders(r)
		return nil
	}

	if ar.options.Address == "" {
		return ar.handle500Error(w, nil, "Address not set")
	}

	// Make a request to Authz Server to verify the request
	req, err := http.NewRequest(http.MethodGet, ar.options.Address, nil)
	if err != nil {
		return ar.handle500Error(w, err, "Unable to create request")
	}

	headerCopyIncluded(r.Header, req.Header, ar.options.RequestHeaders, true)
	headerCookieRedact(r, ar.options.RequestIncludedCookies, false)

	// TODO: Add support for headers from upstream proxies. This will likely involve implementing some form of
	//       proxy specific trust system within Zoraxy.
	if ar.options.UseXOriginalHeaders {
		rSetXOriginalHeaders(r, req)
	} else {
		rSetXForwardedHeaders(r, req)
	}

	if ar.options.RequestIncludeBody {
		if err = rCopyBody(r, req); err != nil {
			return ar.handle500Error(w, err, "Unable to perform forwarded auth due to a request copy error")
		}
	}

	// Make the Authz Request.
	respForwarded, err := ar.client.Do(req)
	if err != nil {
		return ar.handle500Error(w, err, "Unable to perform forwarded auth due to a request error")
	}

	defer func() {
		if err := respForwarded.Body.Close(); err != nil {
			ar.options.Logger.PrintAndLog(LogTitle, "Failed to close response body", err)
		}
	}()

	// Responses within the 200-299 range are considered successful and allow the proxy to handle the request.
	if respForwarded.StatusCode >= http.StatusOK && respForwarded.StatusCode < http.StatusMultipleChoices {
		if len(ar.options.ResponseClientHeaders) != 0 {
			headerCopyIncluded(respForwarded.Header, w.Header(), ar.options.ResponseClientHeaders, false)
		}

		headerCookieRedact(r, ar.options.RequestExcludedCookies, true)

		if len(ar.options.ResponseHeaders) != 0 {
			// Copy specific user-specified headers from the response of the forward auth request to the request sent to the
			// upstream server/next hop.
			headerReplaceIncluded(respForwarded.Header, r.Header, ar.options.ResponseHeaders)
		}

		// Return the request to the proxy for forwarding to the backend.
		return nil
	}

	// Copy the unsuccessful response.
	headerCopyExcluded(respForwarded.Header, w.Header(), nil)

	if ar.options.UseXOriginalHeaders && respForwarded.StatusCode == 401 && respForwarded.Header.Get(HeaderLocation) != "" {
		w.WriteHeader(http.StatusFound)
	} else {
		w.WriteHeader(respForwarded.StatusCode)
	}

	if _, err = io.Copy(w, respForwarded.Body); err != nil {
		return ar.handle500Error(w, err, "Unable to copy response")
	}

	return ErrUnauthorized
}

// ClearResponseHeaders removes the configured response headers from the request.
func (ar *AuthRouter) ClearResponseHeaders(r *http.Request) {
	headerReplaceIncluded(nil, r.Header, ar.options.ResponseHeaders)
}

// handle500Error is func intended on factorizing a commonly repeated functional flow within this provider.
func (ar *AuthRouter) handle500Error(w http.ResponseWriter, err error, message string) error {
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

	ar.options.Logger.PrintAndLog(LogTitle, message, err)

	return ErrInternalServerError
}

func (ar *AuthRouter) logOptions() {
	ar.options.Logger.PrintAndLog(LogTitle, fmt.Sprintf("Forward Authz Options -> Address: %s, Response Headers: %s, Response Client Headers: %s, Request Headers: %s, Request Included Cookies: %s, Request Excluded Cookies: %s, Request Include Body: %t, Use X-Original Headers: %t, Ignored Paths: %s", ar.options.Address, strings.Join(ar.options.ResponseHeaders, ";"), strings.Join(ar.options.ResponseClientHeaders, ";"), strings.Join(ar.options.RequestHeaders, ";"), strings.Join(ar.options.RequestIncludedCookies, ";"), strings.Join(ar.options.RequestExcludedCookies, ";"), ar.options.RequestIncludeBody, ar.options.UseXOriginalHeaders, strings.Join(ar.options.IgnoredPaths, ";")), nil)
}
