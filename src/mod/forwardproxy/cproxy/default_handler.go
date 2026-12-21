package cproxy

import "net/http"

type defaultHandler struct {
	filter          Filter
	clientConnector clientConnector
	serverConnector serverConnector
	meter           monitor
}

func newHandler(filter Filter, clientConnector clientConnector, serverConnector serverConnector, meter monitor) *defaultHandler {
	return &defaultHandler{
		filter:          filter,
		clientConnector: clientConnector,
		serverConnector: serverConnector,
		meter:           meter,
	}
}

func (h *defaultHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	h.meter.Measure(MeasurementHTTPRequest)

	if request.Method != "CONNECT" {
		h.meter.Measure(MeasurementBadMethod)
		writeResponseStatus(response, http.StatusMethodNotAllowed)

	} else if !h.filter.IsAuthorized(response, request) {
		h.meter.Measure(MeasurementUnauthorizedRequest)
		//writeResponseStatus(response, http.StatusUnauthorized)
	} else if client := h.clientConnector.Connect(response); client == nil {
		h.meter.Measure(MeasurementClientConnectionFailed)
		writeResponseStatus(response, http.StatusNotImplemented)

	} else if connection := h.serverConnector.Connect(client, request.URL.Host); connection == nil {
		h.meter.Measure(MeasurementServerConnectionFailed)
		_, _ = client.Write(statusBadGateway)
		_ = client.Close()

	} else {
		h.meter.Measure(MeasurementProxyReady)
		_, _ = client.Write(statusReady)
		connection.Proxy()
		h.meter.Measure(MeasurementProxyComplete)
	}
}

func writeResponseStatus(response http.ResponseWriter, statusCode int) {
	http.Error(response, http.StatusText(statusCode), statusCode)
}

var (
	statusBadGateway = []byte("HTTP/1.1 502 Bad Gateway\r\n\r\n")
	statusReady      = []byte("HTTP/1.1 200 OK\r\n\r\n")
)
