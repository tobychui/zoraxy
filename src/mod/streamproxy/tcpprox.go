package streamproxy

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"imuslab.com/zoraxy/mod/netutils"
)

// func isValidIP(ip string) bool {
// 	parsedIP := net.ParseIP(ip)
// 	return parsedIP != nil
// }

func isValidPort(port string) bool {
	portInt, err := strconv.Atoi(port)
	if err != nil {
		return false
	}

	if portInt < 1 || portInt > 65535 {
		return false
	}

	return true
}

func (c *ProxyRelayInstance) connCopy(conn1 net.Conn, conn2 net.Conn, wg *sync.WaitGroup, accumulator *int64) {
	defer wg.Done()
	n, _ := io.Copy(conn1, conn2)
	*accumulator += n // Add to accumulator
	// Close both ends whether the copy ended with EOF or an error (e.g. the other
	// direction already closed the socket), so the opposite copy returns too.
	// The slower direction always finds both ends closed, that is not a failure.
	if err := conn1.Close(); err != nil && !netutils.IsConnClosedError(err) {
		c.LogMsg("[x] failed to close connection", err)
	}
	if err := conn2.Close(); err != nil && !netutils.IsConnClosedError(err) {
		c.LogMsg("[x] failed to close connection", err)
	}
	c.LogMsg("[←] close the connect at local:["+conn1.LocalAddr().String()+"] and remote:["+conn1.RemoteAddr().String()+"]", nil)
}

// isIPv4Pair reports whether both addresses can be written as IPv4 in a PROXY
// header. This includes IPv4-mapped IPv6 addresses, which is how a dual-stack
// listener may report its IPv4 clients. A header carries a single address
// family, so any other pair has to be written as IPv6.
func isIPv4Pair(src, dst net.IP) bool {
	return src.To4() != nil && dst.To4() != nil
}

func WriteProxyProtocolHeader(dst net.Conn, src net.Conn, version ProxyProtocolVersion) error {
	clientAddr, ok1 := src.RemoteAddr().(*net.TCPAddr)
	proxyAddr, ok2 := src.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("invalid TCP address for proxy protocol")
	}

	transport := proxyproto.TCPv6
	if isIPv4Pair(clientAddr.IP, proxyAddr.IP) {
		transport = proxyproto.TCPv4
	}

	header := proxyproto.Header{
		Version:           byte(convertProxyProtocolVersionToInt(version)),
		Command:           proxyproto.PROXY,
		TransportProtocol: transport,
		SourceAddr:        clientAddr,
		DestinationAddr:   proxyAddr,
	}

	_, err := header.WriteTo(dst)
	return err
}

func (c *ProxyRelayInstance) forward(conn1 net.Conn, conn2 net.Conn, aTob *int64, bToa *int64) {
	msg := fmt.Sprintf("[+] start transmit. [%s],[%s] <-> [%s],[%s]",
		conn1.LocalAddr().String(), conn1.RemoteAddr().String(),
		conn2.LocalAddr().String(), conn2.RemoteAddr().String())
	c.LogMsg(msg, nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go c.connCopy(conn1, conn2, &wg, aTob)
	go c.connCopy(conn2, conn1, &wg, bToa)
	wg.Wait()
}

func (c *ProxyRelayInstance) accept(listener net.Listener) (net.Conn, error) {
	conn, err := listener.Accept()
	if err != nil {
		return nil, err
	}

	// Check if connection is allowed by access control policy
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		accessRule := c.getEffectiveAccessRule()
		if accessRule != nil {
			if !accessRule.AllowConnectionAccess(conn) {
				time.Sleep(300 * time.Millisecond)
				if err := conn.Close(); err != nil {
					c.LogMsg("[x] Failed to close rejected connection", err)
				}
				c.LogMsg("[x] Connection from "+addr.IP.String()+" rejected by access control policy", nil)
				return nil, errors.New("Connection from " + addr.IP.String() + " rejected by access control policy")
			}
		} else if !c.parent.Options.AccessControlHandler(conn) {
			time.Sleep(300 * time.Millisecond)
			if err := conn.Close(); err != nil {
				c.LogMsg("[x] Failed to close rejected connection", err)
			}
			c.LogMsg("[x] Connection from "+addr.IP.String()+" rejected by access control policy", nil)
			return nil, errors.New("Connection from " + addr.IP.String() + " rejected by access control policy")
		}
	}

	c.LogMsg("[√] accept a new client. remote address:["+conn.RemoteAddr().String()+"], local address:["+conn.LocalAddr().String()+"]", nil)
	return conn, nil
}

func startListener(address string) (net.Listener, error) {
	log.Println("[+]", "try to start server on:["+address+"]")
	server, err := net.Listen("tcp", address)
	if err != nil {
		return nil, errors.New("listen address [" + address + "] faild")
	}
	log.Println("[√]", "start listen at address:["+address+"]")
	return server, nil
}

/*
	Forwarder Functions
*/

/*
portA -> server
server -> portB
*/
func (c *ProxyRelayInstance) Port2host(allowPort string, targetAddress string, stopChan chan bool) error {
	listenerStartingAddr := allowPort
	if isValidPort(allowPort) {
		// number only, e.g. 8080
		listenerStartingAddr = "0.0.0.0:" + allowPort
	} else if strings.HasPrefix(allowPort, ":") && isValidPort(allowPort[1:]) {
		// port number starting with :, e.g. :8080
		listenerStartingAddr = "0.0.0.0" + allowPort
	}

	server, err := startListener(listenerStartingAddr)
	if err != nil {
		return err
	}

	targetAddress = strings.TrimSpace(targetAddress)

	// Start stop handler
	go func() {
		<-stopChan
		c.LogMsg("[x] Received stop signal. Exiting Port to Host forwarder", nil)
		if err := server.Close(); err != nil {
			c.LogMsg("[x] Failed to close listener", err)
		}
	}()

	// Start blocking loop for accepting connections
	for {
		conn, err := c.accept(server)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				// Terminate by stop chan. Exit listener loop
				return nil
			}
			// Connection error. Retry
			continue
		}

		go func(targetAddress string) {
			c.LogMsg("[+] start connect host:["+targetAddress+"]", nil)
			target, err := net.Dial("tcp", targetAddress)
			if err != nil {
				// temporarily unavailable, don't use fatal.
				c.LogMsg("[x] connect target address ["+targetAddress+"] failed. retry in "+strconv.Itoa(c.Timeout)+" seconds.", nil)
				if err := conn.Close(); err != nil {
					c.LogMsg("[x] failed to close connection", err)
				}
				c.LogMsg("[←] close the connect at local:["+conn.LocalAddr().String()+"] and remote:["+conn.RemoteAddr().String()+"]", nil)
				time.Sleep(time.Duration(c.Timeout) * time.Second)
				return
			}
			c.LogMsg("[→] connect target address ["+targetAddress+"] success.", nil)

			if c.ProxyProtocolVersion != ProxyProtocolDisabled {
				c.LogMsg("[+] write proxy protocol header to target address ["+targetAddress+"]", nil)
				err = WriteProxyProtocolHeader(target, conn, c.ProxyProtocolVersion)
				if err != nil {
					c.LogMsg("[x] Write proxy protocol header failed: "+err.Error(), nil)
					if err := target.Close(); err != nil {
						c.LogMsg("[x] failed to close target connection", err)
					}
					if err := conn.Close(); err != nil {
						c.LogMsg("[x] failed to close connection", err)
					}
					c.LogMsg("[←] close the connect at local:["+conn.LocalAddr().String()+"] and remote:["+conn.RemoteAddr().String()+"]", nil)
					time.Sleep(time.Duration(c.Timeout) * time.Second)
					return
				}
			}

			c.forward(target, conn, c.aTobAccumulatedByteTransfer, c.bToaAccumulatedByteTransfer)
		}(targetAddress)
	}
}
