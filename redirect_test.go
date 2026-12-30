package vpndetection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

// A write with no body, redirected elsewhere with its method kept, is not sent
// there: that server's answer would pass for the API's.
func TestAWriteWithNoBodyGoesToNoOtherOrigin(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.WriteString(w, `{"rc":"OK"}`)
	}))
	defer other.Close()
	for _, status := range []int{307, 308} {
		api := httptest.NewServer(http.RedirectHandler(other.URL, status))
		client, err := New(WithBaseURL(api.URL), WithAPIKey("k"))
		if err != nil {
			t.Fatal(err)
		}
		for name, call := range map[string]func() error{
			"RevokeSelf": func() error { return client.APIKeys.RevokeSelf(t.Context()) },
			"Delete":     func() error { return client.Delivery.Delete(t.Context(), destinationID) },
		} {
			var refused *Error
			if err := call(); !errors.As(err, &refused) || refused.StatusCode != status || reached.Load() != 0 {
				t.Errorf("%s on %d: %v, the other origin was sent %d", name, status, err, reached.Load())
			}
		}
		api.Close()
	}
}
