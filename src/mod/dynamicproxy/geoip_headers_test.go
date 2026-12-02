package dynamicproxy

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/dynamicproxy/rewrite"
	"imuslab.com/zoraxy/mod/geodb"
	"imuslab.com/zoraxy/mod/info/logger"
)

func TestGeoIPUpstreamHeaders(t *testing.T) {
	geoDir := t.TempDir()
	for file, data := range map[string]string{
		"geoipv4.csv": "1.10.0.1,1.10.0.254,PK\n1.11.0.1,1.11.0.254,ZZ\n",
		"geoipv6.csv": "2001:4860::1,2001:4860::ff,PK\n",
	} {
		if err := os.WriteFile(filepath.Join(geoDir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := geodb.NewGeoDb(nil, &geodb.StoreOptions{ExternalGeoDBFolder: geoDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	testLogger, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	// Set up the access rule without starting the public IP monitor.
	controller := &access.Controller{
		Options:         &access.Options{ConfigFolder: geoDir},
		ProxyAccessRule: &sync.Map{},
	}
	rule := &access.AccessRule{ID: "geoip", TrustProxyHeadersOnly: true}
	if err := controller.AddNewAccessRule(rule); err != nil {
		t.Fatal(err)
	}
	controller.AddTrustedProxy("192.168.1.2", "test")
	router := &Router{Option: &RouterOption{
		AccessController: controller,
		GeodbStore:       store,
		Logger:           testLogger,
	}}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			upgrader := websocket.Upgrader{}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			conn.WriteJSON(r.Header)
			return
		}
		json.NewEncoder(w).Encode(r.Header)
	}))
	t.Cleanup(backend.Close)
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler := &ProxyHandler{Parent: router}
	target := &VirtualDirectoryEndpoint{
		MatchingPath: "/",
		Domain:       backendURL.Host,
		proxy:        dpcore.NewDynamicProxyCore(backendURL, "", &dpcore.DpcoreOptions{}),
		parent: &ProxyEndpoint{
			parent:                       router,
			AccessFilterUUID:             rule.ID,
			EnableWebsocketCustomHeaders: true,
			HeaderRewriteRules: &HeaderRewriteRules{UserDefinedHeaders: []*rewrite.UserDefinedHeader{
				{Key: "X-Country-Code", Value: "$geoip_country_code"},
				{Key: "X-Country-Name", Value: "$geoip_country_name"},
				{Key: "X-Peer-IP", Value: "$remote_ip"},
			}},
		},
	}
	rawTarget := *target
	rawTarget.parent = &ProxyEndpoint{
		parent:                       router,
		AccessFilterUUID:             rule.ID,
		EnableWebsocketCustomHeaders: true,
		EnableWebsocketRawForwarding: true,
		HeaderRewriteRules:           target.parent.HeaderRewriteRules,
	}

	for _, tc := range []struct {
		name, peerIP, forwardedHeader, forwardedIP string
		wantCountry                                bool
	}{
		{name: "IPv4", peerIP: "1.10.0.10", wantCountry: true},
		{name: "IPv6", peerIP: "2001:4860::10", wantCountry: true},
		{name: "unknown", peerIP: "1.9.0.10"},
		{name: "unknown code", peerIP: "1.11.0.10"},
		{name: "loopback", peerIP: "127.0.0.1"},
		{name: "private", peerIP: "fd00::1"},
		{name: "untrusted X-Real-IP", peerIP: "192.168.1.3", forwardedHeader: "X-Real-IP", forwardedIP: "1.10.0.10"},
		{name: "untrusted X-Forwarded-For", peerIP: "192.168.1.3", forwardedHeader: "X-Forwarded-For", forwardedIP: "1.10.0.10"},
		{name: "trusted proxy", peerIP: "192.168.1.2", forwardedHeader: "X-Forwarded-For", forwardedIP: "1.10.0.10, 192.168.1.4", wantCountry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			headers.Set("X-Country-Code", "spoofed-code")
			headers.Set("X-Country-Name", "spoofed-name")
			if tc.forwardedHeader != "" {
				headers.Set(tc.forwardedHeader, tc.forwardedIP)
			}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = net.JoinHostPort(tc.peerIP, "1234")
				if r.URL.Path == "/raw" {
					handler.vdirRequest(w, r, &rawTarget)
					return
				}
				handler.vdirRequest(w, r, target)
			}))
			defer proxy.Close()
			checkHeaders := func(t *testing.T, got http.Header) {
				t.Helper()
				if tc.wantCountry {
					if got.Get("X-Country-Code") != "PK" || got.Get("X-Country-Name") != "Pakistan" {
						t.Errorf("expected PK / Pakistan, got %v", got)
					}
				} else if len(got.Values("X-Country-Code")) != 0 || len(got.Values("X-Country-Name")) != 0 {
					t.Errorf("expected country headers to be removed, got %v", got)
				}
				if got.Get("X-Peer-IP") != tc.peerIP {
					t.Errorf("$remote_ip = %q, want %q", got.Get("X-Peer-IP"), tc.peerIP)
				}
			}
			t.Run("HTTP", func(t *testing.T) {
				req, err := http.NewRequest(http.MethodGet, proxy.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header = headers
				resp, err := proxy.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				var got http.Header
				if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
					t.Fatalf("response %s: %v", resp.Status, err)
				}
				checkHeaders(t, got)
			})
			for _, path := range []string{"/message", "/raw"} {
				t.Run("WebSocket"+path, func(t *testing.T) {
					wsURL := "ws" + proxy.URL[len("http"):] + path
					conn, _, err := websocket.DefaultDialer.Dial(wsURL, headers)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatal(err)
					}
					var got http.Header
					if err := conn.ReadJSON(&got); err != nil {
						t.Fatal(err)
					}
					checkHeaders(t, got)
				})
			}
		})
	}
}
