package plugins

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// StartDynamicForwardRouter create and start a dynamic forward router for
// this plugin
func (p *Plugin) StartDynamicForwardRouter() error {
	// Create a new dpcore object to forward the traffic to the plugin
	targetURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + p.Spec.DynamicCaptureIngress)
	if err != nil {
		fmt.Println("Failed to parse target URL: "+targetURL.String(), err)
		return err
	}
	thisRouter := dpcore.NewDynamicProxyCore(targetURL, "", &dpcore.DpcoreOptions{})
	p.dynamicRouteProxy = thisRouter
	return nil
}

// StopDynamicForwardRouter stops the dynamic forward router for this plugin
func (p *Plugin) StopDynamicForwardRouter() {
	if p.dynamicRouteProxy != nil {
		p.dynamicRouteProxy = nil
	}
}

// AcceptDynamicRoute returns whether this plugin accepts dynamic route
func (p *Plugin) AcceptDynamicRoute() bool {
	return p.Spec.DynamicCaptureSniff != "" && p.Spec.DynamicCaptureIngress != ""
}

// Denial is a request a dynamic capture sniffer rejected (286). Zoraxy has
// already answered the client; the router only records it in the log.
type Denial struct {
	Status int
	Plugin string // ID of the plugin that denied the request, as a short token
	Reason string // short token from X-Zoraxy-Deny-Reason, may be empty
}

// maxDenyReasonLen caps the plugin-chosen reason that ends up in the access log.
const maxDenyReasonLen = 64

// sanitizeDenyReason turns the plugin's reason into a short single-line token:
// letters, digits, '.', '_' and '-' are kept, every other run becomes one '-'.
func sanitizeDenyReason(reason string) string {
	var b strings.Builder
	dash := false
	for _, c := range reason {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteRune(c)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= maxDenyReasonLen {
			break
		}
	}
	out := b.String()
	if len(out) > maxDenyReasonLen {
		out = out[:maxDenyReasonLen]
	}
	return strings.TrimRight(out, "-")
}

// HandleDynamicRoute asks the plugin's sniff endpoint about the request.
// handled is true when the plugin took the request or denied it; denial is
// set only for a deny, so the caller can log it.
func (p *Plugin) HandleDynamicRoute(w http.ResponseWriter, r *http.Request, clientIP string) (handled bool, denial *Denial) {
	//Make sure p.Spec.DynamicCaptureSniff and p.Spec.DynamicCaptureIngress are not empty and start with /
	if !p.AcceptDynamicRoute() {
		return false, nil
	}

	//Make sure the paths start with / and do not end with /
	if !strings.HasPrefix(p.Spec.DynamicCaptureSniff, "/") {
		p.Spec.DynamicCaptureSniff = "/" + p.Spec.DynamicCaptureSniff
	}
	p.Spec.DynamicCaptureSniff = strings.TrimSuffix(p.Spec.DynamicCaptureSniff, "/")
	if !strings.HasPrefix(p.Spec.DynamicCaptureIngress, "/") {
		p.Spec.DynamicCaptureIngress = "/" + p.Spec.DynamicCaptureIngress
	}
	p.Spec.DynamicCaptureIngress = strings.TrimSuffix(p.Spec.DynamicCaptureIngress, "/")

	//Send the request to the sniff endpoint
	sniffURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + p.Spec.DynamicCaptureSniff + "/")
	if err != nil {
		//Error when parsing the sniff URL, let the next plugin handle the request
		return false, nil
	}

	// Create an instance of CustomRequest with the original request's data
	forwardReq := zoraxy_plugin.EncodeForwardRequestPayload(r, clientIP)

	// A plugin that declared dynamic_capture_sniff_body_kb gets a bounded
	// prefix of the request body with its one sniff call.
	if limit := sniffBodyLimit(p.Spec.DynamicCaptureSniffBodyKB); limit > 0 && requestHasBody(r) {
		if err := attachSniffBody(r, &forwardReq, limit); err != nil {
			// The client broke off the upload. The request cannot complete,
			// and forwarding the part read so far would skip the sniffer.
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return true, nil
		}
	}

	// Encode the custom request object into JSON
	jsonData, err := json.Marshal(forwardReq)
	if err != nil {
		// Error when encoding the request, let the next plugin handle the request
		return false, nil
	}

	//Generate a unique request ID
	uniqueRequestID := uuid.New().String()

	req, err := http.NewRequest("POST", sniffURL.String(), bytes.NewBuffer(jsonData))
	if err != nil {
		// Error when creating the request, let the next plugin handle the request
		return false, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Zoraxy-RequestID", uniqueRequestID)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		// Error when sending the request, let the next plugin handle the request
		return false, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == int(zoraxy_plugin.ControlStatusCode_DENY) {
		// Plugin asked Zoraxy to reject this request. Answer the client directly
		// and do not forward the request anywhere.
		status := http.StatusForbidden
		if v, err := strconv.Atoi(resp.Header.Get("X-Zoraxy-Deny-Status")); err == nil && v >= 400 && v <= 599 {
			status = v
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		w.Write([]byte(http.StatusText(status)))
		return true, &Denial{Status: status, Plugin: sanitizeDenyReason(p.Spec.ID), Reason: sanitizeDenyReason(resp.Header.Get("X-Zoraxy-Deny-Reason"))}
	}

	if resp.StatusCode != http.StatusOK {
		// Sniff endpoint did not return OK, let the next plugin handle the request
		return false, nil
	}

	p.dynamicRouteProxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{
		UseTLS:       false,
		OriginalHost: r.Host,
		ProxyDomain:  "127.0.0.1:" + strconv.Itoa(p.AssignedPort),
		NoCache:      true,
		PathPrefix:   p.Spec.DynamicCaptureIngress,
		AllowUpgrade: true,
		UpstreamHeaders: [][]string{
			{"X-Zoraxy-RequestID", uniqueRequestID},
		},
	})
	return true, nil
}

// sniffBodyMaxKB caps the body prefix a plugin can ask for. For every request
// with a body on the plugin's routes, Zoraxy reads the prefix into memory before
// anything is forwarded, holds it until the body has been passed on and sends
// it again base64-encoded in the sniff payload. The cap bounds that memory and
// the wait before forwarding, whatever a plugin declares.
const sniffBodyMaxKB = 128

// sniffBodyLimit turns the declared KiB into bytes: 0 for none, at most 128 KiB.
func sniffBodyLimit(kb int) int {
	if kb <= 0 {
		return 0
	}
	if kb > sniffBodyMaxKB {
		kb = sniffBodyMaxKB
	}
	return kb * 1024
}

// requestHasBody reports whether the request carries a body (known length or chunked).
func requestHasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// attachSniffBody reads at most limit bytes of the request body into the
// sniff payload and puts them back in front of the remaining body, so the
// upstream (or the plugin ingress) still sees the complete, unchanged request.
func attachSniffBody(r *http.Request, payload *zoraxy_plugin.DynamicSniffForwardRequest, limit int) error {
	original := r.Body
	// One byte more than the limit tells whether the body is longer.
	buf, err := io.ReadAll(io.LimitReader(original, int64(limit)+1))
	if err != nil {
		return err
	}
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), original), Closer: original}
	payload.BodyIncluded = true
	if len(buf) > limit {
		payload.BodyTruncated = true
		buf = buf[:limit]
	}
	payload.Body = buf
	return nil
}

type replayBody struct {
	io.Reader
	io.Closer
}
