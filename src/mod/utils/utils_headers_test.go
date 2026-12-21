package utils

import (
	"net/http"
	"reflect"
	"testing"
)

func TestRemoveHeaders(t *testing.T) {
	names := []string{"Remote-User", "Remote-Groups"}
	for name, test := range map[string]struct{ header, want http.Header }{
		"every spelling": {
			http.Header{"Remote-User": {"a", "b"}, "Remote_user": {"a"}, "REMOTE.USER": {"a"}, "Remote_groups": {"a"}, "Remote-User-Id": {"keep"}, "Remoteuser": {"keep"}},
			http.Header{"Remote-User-Id": {"keep"}, "Remoteuser": {"keep"}},
		},
		"connection tokens": {
			http.Header{"Connection": {"Remote-User, keep-alive", "remote-groups,Upgrade"}, "Upgrade": {"websocket"}},
			http.Header{"Connection": {"keep-alive, Upgrade"}, "Upgrade": {"websocket"}},
		},
		"connection with listed names only": {
			http.Header{"Connection": {"Remote-User, Remote-Groups"}},
			http.Header{},
		},
		"unrelated connection untouched": {
			http.Header{"Connection": {"close", "X-Other,TE"}},
			http.Header{"Connection": {"close", "X-Other,TE"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			RemoveHeaders(test.header, names)
			if !reflect.DeepEqual(test.header, test.want) {
				t.Errorf("got %v, want %v", test.header, test.want)
			}
		})
	}
}
