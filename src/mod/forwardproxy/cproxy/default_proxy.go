package cproxy

import (
	"io"
	"sync"
)

type defaultProxy struct {
	client Socket
	server Socket
	waiter *sync.WaitGroup
}

func newProxy(client, server Socket) *defaultProxy {
	waiter := &sync.WaitGroup{}
	waiter.Add(2) // wait on both client->server and server->client streams

	return &defaultProxy{
		waiter: waiter,
		client: client,
		server: server,
	}
}

func (p *defaultProxy) Proxy() {
	go p.streamAndClose(p.client, p.server)
	go p.streamAndClose(p.server, p.client)
	p.closeSockets()
}

func (p *defaultProxy) streamAndClose(reader, writer Socket) {
	_, _ = io.Copy(writer, reader)

	tryCloseRead(reader)
	tryCloseWrite(writer)

	p.waiter.Done()
}

func tryCloseRead(socket Socket) {
	if tcp, ok := socket.(tcpSocket); ok {
		_ = tcp.CloseRead()
	}
}

func tryCloseWrite(socket Socket) {
	if tcp, ok := socket.(tcpSocket); ok {
		_ = tcp.CloseWrite()
	}
}

func (p *defaultProxy) closeSockets() {
	p.waiter.Wait()
	_ = p.client.Close()
	_ = p.server.Close()
}
