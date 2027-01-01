package logger

/*
	Traffic Log

	This script log the traffic of HTTP requests

*/
import (
	"net/http"
	"strconv"
	"time"

	"imuslab.com/zoraxy/mod/netutils"
)

// Log HTTP request. Note that this must run in go routine to prevent any blocking
// in reverse proxy router.
//
// clientIP must be resolved by the caller (e.g. via the access rule / trusted proxy
// aware resolver) instead of being derived here, so that untrusted proxy headers
// (X-Forwarded-For, X-Real-IP, etc.) cannot be used to spoof the logged source IP.
// Only the network of clientIP is logged if SetClientIPAnonymization is enabled.
func (l *Logger) LogHTTPRequest(r *http.Request, reqclass string, statusCode int, downstreamHostname string, upstreamHostname string, clientIP string) {
	go func() {
		if l.anonymizeIP.Load() {
			clientIP = netutils.AnonymizeIP(clientIP)
		}
		requestURI := r.RequestURI
		statusCodeString := strconv.Itoa(statusCode)

		// Pretty print for debugging
		// fmt.Printf("------------\nRequest URL: %s (class: %s) \nUpstream Hostname: %s\nDownstream Hostname: %s\nStatus Code: %s\n", r.URL, reqclass, upstreamHostname, downstreamHostname, statusCodeString)
		// Nothing is logged if the logger is not initiated
		l.writeLine("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [router:" + toSingleLine(reqclass) + "] [origin:" + toSingleLine(downstreamHostname) + "] [client: " + toSingleLine(clientIP) + "] [useragent: " + toSingleLine(r.UserAgent()) + "] " + toSingleLine(r.Method) + " " + toSingleLine(requestURI) + " " + statusCodeString)
	}()
}
