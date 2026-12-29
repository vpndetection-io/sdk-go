// A user and password inside a base URL are sent as they were, and reach
// nothing the library prints or hands to a browser.

package vpndetection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestALoginInTheBaseURLIsSentAndNeverPrinted(t *testing.T) {
	var basic []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, _ := r.BasicAuth()
		basic = append(basic, user+" "+password)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"no"}`)
	}))
	t.Cleanup(origin.Close)
	address := strings.TrimPrefix(origin.URL, "http://")

	for _, login := range []string{"alice:s3cretpw", "s3crettoken"} {
		basic = nil
		client, err := New(WithBaseURL("http://" + login + "@" + address))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, _ = client.Lookup(t.Context(), "1.1.1.1")
		_, _ = client.Oauth.Metadata(t.Context())
		user, password, _ := strings.Cut(login, ":")
		if want := user + " " + password; len(basic) != 2 || basic[0] != want || basic[1] != want {
			t.Errorf("%s: the origin was sent %q, want %q twice", login, basic, want)
		}
		link, err := client.Oauth.AuthorizationURL("id", "https://app.example/cb", "challenge", AuthorizationURLOptions{})
		if err != nil {
			t.Fatalf("AuthorizationURL: %v", err)
		}
		if want := "http://" + address + "/oauth/authorize?"; !strings.HasPrefix(link, want) {
			t.Errorf("AuthorizationURL = %q, want it to start %q", link, want)
		}
		printed := fmt.Sprintf("%v %+v %#v %v %+v %#v %v %#v", client, client, client, client.Oauth, client.Oauth,
			client.Oauth, client.Database, client.Database)
		assertNoLogin(t, "a printed client", printed+link)

		// Nothing listens: the transport's own error names the request.
		closed, err := New(WithBaseURL("http://"+login+"@127.0.0.1:1"), WithRetries(0))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		calls := map[string]func(context.Context) error{
			"Lookup": func(ctx context.Context) error { _, err := closed.Lookup(ctx, "1.1.1.1"); return err },
			"LookupBatch": func(ctx context.Context) error {
				answers, err := closed.LookupBatch(ctx, []string{"1.1.1.1"})
				return errors.Join(err, answers["1.1.1.1"].Err)
			},
			"List":     func(ctx context.Context) error { _, err := closed.Database.List(ctx); return err },
			"Metadata": func(ctx context.Context) error { _, err := closed.Oauth.Metadata(ctx); return err },
			"Revoke":   func(ctx context.Context) error { return closed.Oauth.Revoke(ctx, "id", "token") },
			"DownloadFile": func(ctx context.Context) error {
				_, err := closed.Database.DownloadFile(ctx, "bogon_ip_v1", FormatCSVGZ, t.TempDir()+"/x")
				return err
			},
		}
		for name, call := range calls {
			err := call(t.Context())
			if err == nil {
				t.Fatalf("%s: answered", name)
			}
			assertNoLogin(t, name, chain(err))
		}
	}
}

// A base URL New refuses is not repeated where it may hold a login.
func TestARefusedBaseURLDoesNotRepeatItsLogin(t *testing.T) {
	for _, base := range []string{
		"alice:s3cretpw@api.example.test",
		"https://alice:s3cretpw@bad host",
		"https://alice:s3cretpw%zz@api.example.test",
		"https://alice:s3cretpw/x@api.example.test",
		"//alice:s3cretpw@api.example.test",
		"https://alice:s3cretpw",
		// An unencoded /, ? or # ends the host early, and the rest reads as a path.
		"https://alice:12/s3cretpw@api.example.test",
		"https://s3crettoken/x@api.example.test",
		"https://alice:12?s3cretpw@api.example.test",
		"https://alice:12#s3cretpw@api.example.test",
	} {
		_, err := New(WithBaseURL(base))
		if err == nil {
			t.Errorf("New(%q) built a client", base)
			continue
		}
		assertNoLogin(t, base, chain(err))
	}
}

// The shared corpus's baseUrlLogin: a password holding a raw /, ? or # ends the
// host early, so the key would be sent to the host the user name spells. Any
// bare @ past the host is refused, the message says how to write one, and no part
// of the URL is repeated.
func TestCorpusABaseURLWithARawLoginIsRefused(t *testing.T) {
	raw, err := os.ReadFile("testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	var data struct {
		BaseURLLogin struct {
			Why      string   `json:"why"`
			Refused  []string `json:"refused"`
			Accepted []string `json:"accepted"`
		} `json:"baseUrlLogin"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	c := data.BaseURLLogin
	if len(c.Refused) == 0 || len(c.Accepted) == 0 {
		t.Fatalf("the corpus carries %+v, want URLs refused and accepted", c)
	}
	refused := append(slices.Clone(c.Refused),
		"https://alice:123@api.vpndetection.io/v1/@edge",
		"https://proxy.example.test/v1/@edge",
		`https://alice\123/456@api.vpndetection.io`,
		`https://alice:123\456@api.vpndetection.io`,
		`https://alice:123/\@api.vpndetection.io`,
		"https://alice:123/456\u2028@api.vpndetection.io",
		"https://alice:123/456\n@api.vpndetection.io",
	)
	for _, base := range refused {
		client, err := New(WithAPIKey("key"), WithBaseURL(base))
		if err == nil || client != nil {
			t.Errorf("New(%q) built a client (%s)", base, c.Why)
			continue
		}
		// Which @ is written %40 matters: a login's own, so written, leaves a URL
		// that names the user as its host.
		for _, advice := range []string{"leaving the @ before the host as it is", "an @ in a path as %40"} {
			if !strings.Contains(err.Error(), advice) {
				t.Errorf("New(%q) said %q, want it to say %q", base, err, advice)
			}
		}
		assertNoLogin(t, base, chain(err))
		// The message alone: the chain's %#v prints pointers, whose digits can
		// spell a part of the URL.
		for _, part := range []string{"https", "123", "456", "12/3", "api.", ".io", "/v1", "proxy", "edge"} {
			if strings.Contains(err.Error(), part) {
				t.Errorf("New(%q) said %q, which holds %q of the URL", base, err, part)
			}
		}
	}
	for _, base := range c.Accepted {
		if _, err := New(WithBaseURL(base)); err != nil {
			t.Errorf("New(%q) = %v, want a client", base, err)
		}
	}
}

// Everything an error says, its causes' included.
func chain(err error) string {
	var said strings.Builder
	var walk func(error)
	walk = func(err error) {
		if err == nil {
			return
		}
		fmt.Fprintf(&said, "%v|%+v|%#v|", err, err, err)
		var named *url.Error
		if errors.As(err, &named) {
			said.WriteString(named.URL + "|")
		}
		switch wrapped := err.(type) {
		case interface{ Unwrap() error }:
			walk(wrapped.Unwrap())
		case interface{ Unwrap() []error }:
			for _, inner := range wrapped.Unwrap() {
				walk(inner)
			}
		}
	}
	walk(err)
	return said.String()
}

func assertNoLogin(t *testing.T, where, said string) {
	t.Helper()
	for _, secret := range []string{"alice", "s3cret"} {
		if strings.Contains(said, secret) {
			t.Errorf("%s holds the login: %s", where, said)
			return
		}
	}
}

// A redirect carries the login to its own origin alone, as a login left in the
// URL would: net/http copies its header to another port on the same host.
func TestALoginIsNotSentToAnotherOriginByARedirect(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	note := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got[r.URL.Path] = r.Header.Get("Authorization")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(other.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r)
		switch r.URL.Path {
		case "/1.1.1.1":
			http.Redirect(w, r, other.URL+"/elsewhere", http.StatusFound)
		case "/8.8.8.8":
			http.Redirect(w, r, "/here", http.StatusFound)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(origin.Close)
	client, err := New(WithBaseURL("http://alice:s3cretpw@" + strings.TrimPrefix(origin.URL, "http://")))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, _ = client.Lookup(t.Context(), "1.1.1.1")
	_, _ = client.Lookup(t.Context(), "8.8.8.8")
	mu.Lock()
	defer mu.Unlock()
	if sent, asked := got["/elsewhere"]; !asked || sent != "" {
		t.Errorf("another origin was asked %v and sent %q, want no login", asked, sent)
	}
	if got["/here"] == "" {
		t.Error("a redirect on the same origin carried no login")
	}
}

// A base URL with a login and an API key too: every API request carries the key
// once, never the login in its place or beside it, and the transfer to object
// storage carries neither.
func TestAKeyIsSentInPlaceOfTheBaseURLsLogin(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{}
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got[r.URL.Path] = r.Header.Values("Authorization")
		if r.URL.Path == "/api/v1/database/download" {
			w.Header().Set("Location", origin.URL+"/blob")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(origin.Close)
	address := strings.TrimPrefix(origin.URL, "http://")
	client, err := New(WithBaseURL("http://alice:s3cretpw@"+address), WithAPIKey("s3cretkey"), WithoutCache())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, _ = client.Lookup(t.Context(), "1.1.1.1")
	_, _ = client.MyIP(t.Context())
	_, _ = client.LookupBatch(t.Context(), []string{"1.1.1.1", "8.8.8.8"})
	_, _ = client.Database.List(t.Context())
	link, err := client.Database.DownloadURL(t.Context(), "bogon_ip_v1", FormatCSVGZ)
	if err != nil || link != origin.URL+"/blob" {
		t.Fatalf("DownloadURL = %q, %v", link, err)
	}
	_, _ = client.Database.DownloadBytes(t.Context(), "bogon_ip_v1", FormatCSVGZ)

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{
		"/1.1.1.1", "/myip", "/batch", "/api/v1/database/list", "/api/v1/database/download",
	} {
		if !slices.Equal(got[path], []string{"Bearer s3cretkey"}) {
			t.Errorf("%s was sent %q, want the key alone", path, got[path])
		}
	}
	if sent, asked := got["/blob"]; !asked || len(sent) != 0 {
		t.Errorf("object storage was asked %v and sent %q, want nothing", asked, sent)
	}
}
