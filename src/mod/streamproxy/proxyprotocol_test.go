package streamproxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

const proxyProtocolTestTimeout = 5 * time.Second

// requireIPv6 skips the test on hosts without a usable IPv6 loopback.
func requireIPv6(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback not available: %v", err)
	}
	_ = ln.Close()
}

// newTestRelay returns a relay instance that accepts every client.
func newTestRelay(version ProxyProtocolVersion) *ProxyRelayInstance {
	var aTob, bToa int64
	return &ProxyRelayInstance{
		Timeout:                     1,
		ProxyProtocolVersion:        version,
		aTobAccumulatedByteTransfer: &aTob,
		bToaAccumulatedByteTransfer: &bToa,
		parent: &Manager{Options: &Options{
			AccessControlHandler: func(net.Conn) bool { return true },
		}},
	}
}

// startTestRelay runs a relay function and stops it when the test ends.
func startTestRelay(t *testing.T, run func(stopChan chan bool) error) {
	t.Helper()
	stopChan := make(chan bool)
	done := make(chan error, 1)
	go func() { done <- run(stopChan) }()
	t.Cleanup(func() {
		select {
		case stopChan <- true:
			if err := <-done; err != nil {
				t.Errorf("relay returned an error: %v", err)
			}
		case err := <-done:
			t.Errorf("relay exited early: %v", err)
		case <-time.After(proxyProtocolTestTimeout):
			t.Error("relay did not stop")
		}
	})
}

// The backend must receive a PROXY header carrying the real client address no
// matter which address family the client used to reach the relay. IPv6 clients
// used to be reset because the header was always declared as TCP over IPv4.
func TestTCPProxyProtocolHeader(t *testing.T) {
	for _, version := range []ProxyProtocolVersion{ProxyProtocolV1, ProxyProtocolV2} {
		for _, tc := range []struct {
			clientHost string
			transport  proxyproto.AddressFamilyAndProtocol
		}{
			{"127.0.0.1", proxyproto.TCPv4},
			{"::1", proxyproto.TCPv6},
		} {
			t.Run(fmt.Sprintf("v%d/%s", version, tc.clientHost), func(t *testing.T) {
				if tc.transport == proxyproto.TCPv6 {
					requireIPv6(t)
				}

				backend, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = backend.Close() }()

				// Reserve a free port for the relay
				probe, err := net.Listen("tcp", ":0")
				if err != nil {
					t.Fatal(err)
				}
				port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
				_ = probe.Close()

				relay := newTestRelay(version)
				startTestRelay(t, func(stopChan chan bool) error {
					return relay.Port2host(port, backend.Addr().String(), stopChan)
				})

				// Retry until the relay is listening
				var client net.Conn
				for deadline := time.Now().Add(proxyProtocolTestTimeout); ; {
					client, err = net.Dial("tcp", net.JoinHostPort(tc.clientHost, port))
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal(err)
					}
					time.Sleep(20 * time.Millisecond)
				}
				defer func() { _ = client.Close() }()
				_ = client.SetDeadline(time.Now().Add(proxyProtocolTestTimeout))
				if _, err := client.Write([]byte("request")); err != nil {
					t.Fatal(err)
				}

				upstream, err := backend.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = upstream.Close() }()
				_ = upstream.SetDeadline(time.Now().Add(proxyProtocolTestTimeout))

				reader := bufio.NewReader(upstream)
				header, err := proxyproto.Read(reader)
				if err != nil {
					t.Fatalf("backend did not receive a valid PROXY header: %v", err)
				}
				if header.Version != byte(version) {
					t.Errorf("header version = %d, want %d", header.Version, version)
				}
				if header.TransportProtocol != tc.transport {
					t.Errorf("transport = %#x, want %#x", header.TransportProtocol, tc.transport)
				}
				if got, want := header.SourceAddr.String(), client.LocalAddr().String(); got != want {
					t.Errorf("source address = %s, want %s", got, want)
				}
				if got, want := header.DestinationAddr.String(), client.RemoteAddr().String(); got != want {
					t.Errorf("destination address = %s, want %s", got, want)
				}

				// The stream itself must still be relayed in both directions
				buf := make([]byte, len("request"))
				if _, err := io.ReadFull(reader, buf); err != nil || string(buf) != "request" {
					t.Fatalf("backend got %q (err %v), want %q", buf, err, "request")
				}
				if _, err := upstream.Write([]byte("response")); err != nil {
					t.Fatal(err)
				}
				buf = make([]byte, len("response"))
				if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "response" {
					t.Fatalf("client got %q (err %v), want %q", buf, err, "response")
				}
			})
		}
	}
}

// Same as above for UDP. The client and the target are independent sockets here,
// so their address families can differ. A header can only carry one family, in
// which case both addresses are written as IPv6.
func TestUDPProxyProtocolHeader(t *testing.T) {
	for _, tc := range []struct {
		clientHost  string
		backendHost string
		transport   proxyproto.AddressFamilyAndProtocol
	}{
		{"127.0.0.1", "127.0.0.1", proxyproto.UDPv4},
		{"::1", "::1", proxyproto.UDPv6},
		{"::1", "127.0.0.1", proxyproto.UDPv6},
		{"127.0.0.1", "::1", proxyproto.UDPv6},
	} {
		t.Run(tc.clientHost+" to "+tc.backendHost, func(t *testing.T) {
			if tc.transport == proxyproto.UDPv6 {
				requireIPv6(t)
			}

			backend, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(tc.backendHost)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = backend.Close() }()

			// Reserve a free port for the relay
			probe, err := net.ListenUDP("udp", nil)
			if err != nil {
				t.Fatal(err)
			}
			port := strconv.Itoa(probe.LocalAddr().(*net.UDPAddr).Port)
			_ = probe.Close()

			relay := newTestRelay(ProxyProtocolV2)
			startTestRelay(t, func(stopChan chan bool) error {
				return relay.ForwardUDP(port, backend.LocalAddr().String(), stopChan)
			})

			client, err := net.Dial("udp", net.JoinHostPort(tc.clientHost, port))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()

			// Datagrams sent before the relay is listening are lost, so keep sending
			// until the backend sees the first one
			buf := make([]byte, 1500)
			n := 0
			for deadline := time.Now().Add(proxyProtocolTestTimeout); ; {
				_, _ = client.Write([]byte("request"))
				_ = backend.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				if n, _, err = backend.ReadFromUDP(buf); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
			}

			header, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(buf[:n])))
			if err != nil {
				t.Fatalf("first datagram %q is not a valid PROXY header: %v", buf[:n], err)
			}
			if header.TransportProtocol != tc.transport {
				t.Errorf("transport = %#x, want %#x", header.TransportProtocol, tc.transport)
			}

			// net.IP.Equal treats an IPv4 address and its IPv4-mapped IPv6 form as equal
			for _, addr := range []struct {
				name      string
				got, want net.Addr
			}{
				{"source", header.SourceAddr, client.LocalAddr()},
				{"destination", header.DestinationAddr, backend.LocalAddr()},
			} {
				got, want := addr.got.(*net.UDPAddr), addr.want.(*net.UDPAddr)
				if !got.IP.Equal(want.IP) || got.Port != want.Port {
					t.Errorf("%s address = %s, want %s", addr.name, got, want)
				}
			}

			_ = backend.SetReadDeadline(time.Now().Add(proxyProtocolTestTimeout))
			if n, _, err = backend.ReadFromUDP(buf); err != nil || string(buf[:n]) != "request" {
				t.Fatalf("backend got %q (err %v), want %q", buf[:n], err, "request")
			}
		})
	}
}
