package cproxy

type defaultServerConnector struct {
	dialer      Dialer
	initializer initializer
}

func newServerConnector(dialer Dialer, initializer initializer) *defaultServerConnector {
	return &defaultServerConnector{dialer: dialer, initializer: initializer}
}

func (c *defaultServerConnector) Connect(client Socket, serverAddress string) proxy {
	server := c.dialer.Dial(serverAddress)
	if server == nil {
		return nil
	}

	if !c.initializer.Initialize(client, server) {
		_ = server.Close()
		return nil
	}

	return newProxy(client, server)
}
