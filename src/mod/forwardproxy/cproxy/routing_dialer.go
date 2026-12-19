package cproxy

type routingDialer struct {
	inner         Dialer
	targetAddress string
}

func newRoutingDialer(config *configuration) Dialer {
	if len(config.DialAddress) == 0 {
		return config.Dialer
	}

	return &routingDialer{inner: config.Dialer, targetAddress: config.DialAddress}
}

func (d *routingDialer) Dial(string) Socket {
	return d.inner.Dial(d.targetAddress)
}
