package streamproxy

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// failingConn has nothing to read and fails to close
type failingConn struct{ net.Conn }

func (failingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (failingConn) Close() error             { return errors.New("unexpected failure") }

// Both directions close both ends, only a close that really failed is worth logging
func TestForwardLogsOnlyRealCloseErrors(t *testing.T) {
	var logs bytes.Buffer // The log package serializes writes, read after forward returned
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	relay := &ProxyRelayInstance{EnableLogging: true}

	client, inbound := tcpPair(t)
	outbound, server := tcpPair(t)
	_ = client.Close()
	var aToB, bToA int64
	relay.forward(inbound, outbound, &aToB, &bToA)
	_ = server.Close()
	if strings.Contains(logs.String(), "failed to close") {
		t.Errorf("normal close was logged as an error:\n%s", logs.String())
	}

	logs.Reset()
	conn, peer := tcpPair(t)
	defer func() { _, _ = conn.Close(), peer.Close() }()
	var wg sync.WaitGroup
	wg.Add(1)
	relay.connCopy(failingConn{conn}, failingConn{peer}, &wg, &aToB)
	if !strings.Contains(logs.String(), "unexpected failure") {
		t.Error("a real close error was not logged")
	}
}

// Stopping a rule closes the sockets of all clients while their relays still use them
func TestUDPRelayLogsOnlyRealCloseErrors(t *testing.T) {
	var logs bytes.Buffer // The log package serializes writes, read after the relay returned
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	relay := &ProxyRelayInstance{EnableLogging: true}

	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	serverAddr := server.LocalAddr().(*net.UDPAddr)

	// The rule stops while the relay waits for the server, or just before it starts to
	for name, stopFirst := range map[string]bool{"while reading": false, "before reading": true} {
		logs.Reset()
		conn := createNewUDPConn(serverAddr, serverAddr, defaultUDPTimeout)
		if conn == nil {
			t.Fatal("unable to open the server connection")
		}
		relay.udpClientMap.Store(conn.ClientAddr.String(), conn)
		if stopFirst {
			relay.CloseAllUDPConnections()
		}
		done := make(chan struct{})
		go func() {
			relay.RunUDPConnectionRelay(conn, server)
			close(done)
		}()
		if !stopFirst {
			time.Sleep(50 * time.Millisecond) // Let the relay start reading
			relay.CloseAllUDPConnections()
		}
		<-done
		if strings.Contains(logs.String(), "Failed to") {
			t.Errorf("stopping %s was logged as an error:\n%s", name, logs.String())
		}
	}

	// Closing a socket that was never opened fails with an unrelated error
	logs.Reset()
	relay.RunUDPConnectionRelay(&udpClientServerConn{ClientAddr: serverAddr, ServerConn: &net.UDPConn{}}, server)
	if !strings.Contains(logs.String(), "Failed to close server connection") {
		t.Error("a real close error was not logged")
	}
}
