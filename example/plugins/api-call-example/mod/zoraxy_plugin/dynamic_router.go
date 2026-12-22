package zoraxy_plugin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

/*

	Dynamic Path Handler

*/

type SniffResult int

const (
	SniffResultAccept SniffResult = iota // Forward the request to this plugin dynamic capture ingress
	SniffResultSkip                      // Skip this plugin and let the next plugin handle the request
	SniffResultDeny                      // Ask Zoraxy to reject the request; see DynamicSniffForwardRequest.Deny for status and reason
)

type SniffHandler func(*DynamicSniffForwardRequest) SniffResult

/*
RegisterDynamicSniffHandler registers a dynamic sniff handler for a path
You can decide to accept or skip the request based on the request header and paths
*/
func (p *PathRouter) RegisterDynamicSniffHandler(sniff_ingress string, mux *http.ServeMux, handler SniffHandler) {
	if !strings.HasSuffix(sniff_ingress, "/") {
		sniff_ingress = sniff_ingress + "/"
	}
	mux.Handle(sniff_ingress, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.enableDebugPrint {
			fmt.Println("Request captured by dynamic sniff path: " + r.RequestURI)
		}

		// Decode the request payload
		jsonBytes, err := io.ReadAll(r.Body)
		if err != nil {
			if p.enableDebugPrint {
				fmt.Println("Error reading request body:", err)
			}
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		payload, err := DecodeForwardRequestPayload(jsonBytes)
		if err != nil {
			if p.enableDebugPrint {
				fmt.Println("Error decoding request payload:", err)
				fmt.Print("Payload: ")
				fmt.Println(string(jsonBytes))
			}
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		// Get the forwarded request UUID
		forwardUUID := r.Header.Get("X-Zoraxy-RequestID")
		payload.requestUUID = forwardUUID
		payload.rawRequest = r

		sniffResult := handler(&payload)
		switch sniffResult {
		case SniffResultAccept:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case SniffResultDeny:
			status := payload.denyStatus
			if status < 400 || status > 599 {
				status = http.StatusForbidden
			}
			w.Header().Set("X-Zoraxy-Deny-Status", strconv.Itoa(status))
			if payload.denyReason != "" {
				w.Header().Set("X-Zoraxy-Deny-Reason", payload.denyReason)
			}
			w.WriteHeader(int(ControlStatusCode_DENY))
			_, _ = w.Write([]byte("DENY"))
		default:
			w.WriteHeader(http.StatusNotImplemented)
			_, _ = w.Write([]byte("SKIP"))
		}
	}))
}

// RegisterDynamicCaptureHandle register the dynamic capture ingress path with a handler
func (p *PathRouter) RegisterDynamicCaptureHandle(capture_ingress string, mux *http.ServeMux, handlefunc func(http.ResponseWriter, *http.Request)) {
	if !strings.HasSuffix(capture_ingress, "/") {
		capture_ingress = capture_ingress + "/"
	}
	mux.Handle(capture_ingress, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.enableDebugPrint {
			fmt.Println("Request captured by dynamic capture path: " + r.RequestURI)
		}

		rewrittenURL := r.RequestURI
		rewrittenURL = strings.TrimPrefix(rewrittenURL, capture_ingress)
		rewrittenURL = strings.ReplaceAll(rewrittenURL, "//", "/")
		if rewrittenURL == "" {
			rewrittenURL = "/"
		}
		if !strings.HasPrefix(rewrittenURL, "/") {
			rewrittenURL = "/" + rewrittenURL
		}
		r.RequestURI = rewrittenURL

		handlefunc(w, r)
	}))
}

/*
	Sniffing and forwarding

	The following functions are here to help with
	sniffing and forwarding requests to the dynamic
	router.
*/
// A custom request object to be used in the dynamic sniffing
type DynamicSniffForwardRequest struct {
	Method     string              `json:"method"`
	Hostname   string              `json:"hostname"`
	URL        string              `json:"url"`
	Header     map[string][]string `json:"header"`
	RemoteAddr string              `json:"remote_addr"`
	ClientIP   string              `json:"client_ip"` // Trusted-proxy resolved client IP; use this instead of the Header or RemoteAddr fields to identify the client
	Host       string              `json:"host"`
	RequestURI string              `json:"request_uri"`
	Proto      string              `json:"proto"`
	ProtoMajor int                 `json:"proto_major"`
	ProtoMinor int                 `json:"proto_minor"`

	// Only set when the plugin declared dynamic_capture_sniff_body_kb and the
	// request has a body. Body holds at most that many KiB of the client's
	// request body. BodyTruncated tells that Body is not the whole body: the
	// body was longer, or the client paused before its end (Zoraxy waits
	// until the client has sent nothing for 2 s, 30 s at most). Treat a
	// truncated body as incomplete. This is the only place the client's body
	// appears: GetRequest() is the sniff call itself, its body is this JSON
	// document.
	BodyIncluded  bool   `json:"body_included,omitempty"`
	Body          []byte `json:"body,omitempty"`
	BodyTruncated bool   `json:"body_truncated,omitempty"`

	/* Internal use */
	denyStatus  int           `json:"-"`
	denyReason  string        `json:"-"`
	rawRequest  *http.Request `json:"-"`
	requestUUID string        `json:"-"`
}

// GetForwardRequestPayload returns a DynamicSniffForwardRequest object from an http.Request object.
// clientIP should be the trusted-proxy resolved client IP (e.g. from the access rule's
// GetClientIP), not re-derived from the raw request headers, otherwise a client can spoof
// its reported IP via X-Forwarded-For / X-Real-IP / etc.
func EncodeForwardRequestPayload(r *http.Request, clientIP string) DynamicSniffForwardRequest {
	return DynamicSniffForwardRequest{
		Method:     r.Method,
		Hostname:   r.Host,
		URL:        r.URL.String(),
		Header:     r.Header,
		RemoteAddr: r.RemoteAddr,
		ClientIP:   clientIP,
		Host:       r.Host,
		RequestURI: r.RequestURI,
		Proto:      r.Proto,
		ProtoMajor: r.ProtoMajor,
		ProtoMinor: r.ProtoMinor,
		rawRequest: r,
	}
}

// DecodeForwardRequestPayload decodes JSON bytes into a DynamicSniffForwardRequest object
func DecodeForwardRequestPayload(jsonBytes []byte) (DynamicSniffForwardRequest, error) {
	var payload DynamicSniffForwardRequest
	err := json.Unmarshal(jsonBytes, &payload)
	if err != nil {
		return DynamicSniffForwardRequest{}, err
	}
	return payload, nil
}

// GetRequest returns the original http.Request object, for debugging purposes
func (dsfr *DynamicSniffForwardRequest) GetRequest() *http.Request {
	return dsfr.rawRequest
}

// GetRequestUUID returns the request UUID
// if this UUID is empty string, that might indicate the request
// is not coming from the dynamic router
func (dsfr *DynamicSniffForwardRequest) GetRequestUUID() string {
	return dsfr.requestUUID
}

// Deny tells Zoraxy to answer the client with the given status (400-599, default 403)
// instead of forwarding the request. Zoraxy logs the request as plugin-deny:<reason>;
// in the reason, anything except letters, digits, '.', '_' and '-' becomes '-',
// and it is cut to 64 characters. Statistics count all denials as plugin-deny.
// Return SniffResultDeny from the sniff handler after calling this.
func (dsfr *DynamicSniffForwardRequest) Deny(status int, reason string) SniffResult {
	dsfr.denyStatus = status
	dsfr.denyReason = reason
	return SniffResultDeny
}
