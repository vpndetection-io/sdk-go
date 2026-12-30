package vpndetection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// net/http follows a 301, 302 or 303 of a write as a GET with no body, which
// would answer for a write that never happened.
func TestARedirectThatWouldTurnAWriteIntoAReadIsNotFollowed(t *testing.T) {
	for _, status := range []int{301, 302, 303} {
		var methods []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			methods = append(methods, r.Method)
			if r.Method != "GET" {
				w.Header().Set("Location", r.URL.Path)
				w.WriteHeader(status)
				return
			}
			_, _ = io.WriteString(w, `{"results":{},"errors":{}}`)
		}))
		defer server.Close()
		client, err := New(WithBaseURL(server.URL), WithAPIKey("k"))
		if err != nil {
			t.Fatal(err)
		}
		err = client.Oauth.Revoke(context.Background(), "id", "token")
		var refused *Error
		if !errors.As(err, &refused) || refused.StatusCode != status || len(methods) != 1 {
			t.Errorf("Revoke on %d: %v, sent %v", status, err, methods)
		}
		methods = nil
		answers, err := client.LookupBatch(context.Background(), []string{"45.83.91.1"})
		if err != nil {
			t.Fatal(err)
		}
		if failed := answers["45.83.91.1"].Err; !errors.As(failed, &refused) || refused.StatusCode != status ||
			len(methods) != 1 {
			t.Errorf("LookupBatch on %d: %v, sent %v", status, failed, methods)
		}
	}
}

// Every account call that writes, the same way.
func TestARedirectedAccountWriteIsNotAnsweredByARead(t *testing.T) {
	for _, status := range []int{301, 302, 303} {
		for _, c := range accountCalls() {
			if c.method == "GET" {
				continue
			}
			var methods []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				methods = append(methods, r.Method)
				if r.Method != "GET" {
					w.Header().Set("Location", r.URL.Path)
					w.WriteHeader(status)
					return
				}
				_, _ = io.WriteString(w, c.answer)
			}))
			client, err := New(WithBaseURL(server.URL), WithAPIKey("k"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.call(t.Context(), client)
			var refused *Error
			if !errors.As(err, &refused) || refused.StatusCode != status || len(methods) != 1 {
				t.Errorf("%s on %d: %v, sent %v", c.name, status, err, methods)
			}
			server.Close()
		}
	}
}
