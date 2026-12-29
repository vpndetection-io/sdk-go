// A visitor's address as a proxy writes it, with its port or in brackets, held
// to the shared corpus's forwardedPort section.

package middleware_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	vpndetection "github.com/vpndetection-io/sdk-go/v6"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

type forwardedPort struct {
	Why   string `json:"why"`
	Cases []struct {
		Name    string `json:"name"`
		Address string `json:"address"`
		Asked   string `json:"asked"`
	} `json:"cases"`
	Expect struct {
		Blocked  bool `json:"blocked"`
		Requests int  `json:"requests"`
	} `json:"expect"`
	Private struct {
		Address  string `json:"address"`
		Names    string `json:"names"`
		Requests int    `json:"requests"`
		Warnings int    `json:"warnings"`
	} `json:"private"`
}

// An origin answering every address as a VPN, keeping the paths it was asked.
type vpnOrigin struct {
	mu     sync.Mutex
	paths  []string
	server *httptest.Server
}

func newVPNOrigin(t *testing.T) *vpnOrigin {
	t.Helper()
	origin := &vpnOrigin{}
	origin.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address := strings.TrimPrefix(r.URL.Path, "/")
		origin.mu.Lock()
		origin.paths = append(origin.paths, address)
		origin.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ip":%q,"is_vpn":true}`, address)
	}))
	t.Cleanup(origin.server.Close)
	return origin
}

func (o *vpnOrigin) asked() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.paths)
}

var headerSelectors = middleware.BindSelectors(func(header http.Header) middleware.RequestView {
	return middleware.RequestView{
		Header:      header.Get,
		FrameworkIP: func() string { return header.Get("X-Peer") },
	}
})

func TestCorpusAnAddressIsReadWithoutItsPort(t *testing.T) {
	c := corpus(t).Middleware.ForwardedPort
	if len(c.Cases) == 0 {
		t.Fatal("the corpus carries no forwardedPort case")
	}
	selectors := []struct {
		name, header string
		selector     middleware.IPSelector[http.Header]
	}{
		{"default", "X-Peer", headerSelectors.Default},
		{"xff", "X-Forwarded-For", headerSelectors.XFF(1)},
		{"header", "X-Client-IP", headerSelectors.Header("X-Client-IP")},
		{"own", "X-Own", func(header http.Header) string { return " " + header.Get("X-Own") + "\t" }},
	}
	for _, s := range selectors {
		for _, sent := range c.Cases {
			t.Run(s.name+"/"+sent.Name, func(t *testing.T) {
				origin := newVPNOrigin(t)
				core, err := middleware.New(middleware.Options[http.Header]{
					APIKey:         "key",
					BaseURL:        origin.server.URL,
					BlockCondition: middleware.Conditions{{"is_vpn": true}},
				}, s.selector)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				header := http.Header{}
				header.Set(s.header, sent.Address)
				lookup, err := core.Evaluate(t.Context(), header)
				if err != nil || lookup.Err != nil {
					t.Fatalf("%q: Evaluate = %+v, %v (%s)", sent.Address, lookup, err, c.Why)
				}
				if lookup.Blocked != c.Expect.Blocked {
					t.Errorf("%q: Blocked = %v, want %v", sent.Address, lookup.Blocked, c.Expect.Blocked)
				}
				if asked := origin.asked(); len(asked) != c.Expect.Requests || asked[0] != sent.Asked {
					t.Errorf("%q: asked for %q, want %q once", sent.Address, asked, sent.Asked)
				}
				if lookup.IP != sent.Asked {
					t.Errorf("%q: handed the app %q, want %q", sent.Address, lookup.IP, sent.Asked)
				}
			})
		}
	}
}

// A private address is read without its port before the bogon check, so it is
// sent nowhere and the warning about a proxy in front comes out.
func TestCorpusAPrivateAddressWithItsPortIsNotPublic(t *testing.T) {
	c := corpus(t).Middleware.ForwardedPort.Private
	origin := newVPNOrigin(t)
	var logged syncBuilder
	core, err := middleware.New(middleware.Options[http.Header]{
		APIKey:         "key",
		BaseURL:        origin.server.URL,
		BlockCondition: middleware.Conditions{{"is_vpn": true}},
		Logger:         slog.New(slog.NewTextHandler(&logged, nil)),
	}, headerSelectors.XFF(1))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	header := http.Header{}
	header.Set("X-Forwarded-For", c.Address)
	lookup, err := core.Evaluate(t.Context(), header)
	if err != nil || lookup.Err != nil || lookup.IP != c.Names {
		t.Fatalf("%q: Evaluate = %+v, %v, want it read as %s", c.Address, lookup, err, c.Names)
	}
	if asked := origin.asked(); len(asked) != c.Requests {
		t.Errorf("asked for %q, want %d requests", asked, c.Requests)
	}
	said := logged.String()
	if got := strings.Count(said, "level=WARN"); got != c.Warnings ||
		!strings.Contains(said, "as "+c.Names+", which is not a public address") {
		t.Errorf("logged %q, want %d warning naming %s", said, c.Warnings, c.Names)
	}
}

// Only a proxy writes a port: the client's own lookup still refuses one.
func TestTheClientsLookupStillRefusesAnAddressWithItsPort(t *testing.T) {
	origin := newVPNOrigin(t)
	client, err := vpndetection.New(vpndetection.WithBaseURL(origin.server.URL))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, sent := range corpus(t).Middleware.ForwardedPort.Cases {
		if sent.Name == "bare-ipv6-is-read-whole" {
			continue
		}
		var refused *vpndetection.Error
		_, err := client.Lookup(context.Background(), sent.Address)
		if !errors.As(err, &refused) || refused.Kind != vpndetection.KindBadRequest {
			t.Errorf("Lookup(%q) = %v, want a bad_request", sent.Address, err)
		}
	}
	if asked := origin.asked(); len(asked) != 0 {
		t.Errorf("asked for %q, want nothing", asked)
	}
}

// A proxy writes a new port for each connection, so the crawler agents an
// address may be looked up with are counted on the address alone.
func TestEveryPortOfAnAddressSharesItsCrawlerAgents(t *testing.T) {
	origin := newVPNOrigin(t)
	core, err := middleware.New(middleware.Options[http.Header]{
		APIKey:    "key",
		BaseURL:   origin.server.URL,
		AllowBots: true,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, headerSelectors.XFF(1))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var withheld []bool
	for n := range middleware.MaxAgentsPerAddress + 1 {
		header := http.Header{}
		header.Set("X-Forwarded-For", fmt.Sprintf("45.83.91.1:%d", 50000+n))
		lookup, err := core.EvaluateAgent(t.Context(), header, fmt.Sprintf("Googlebot/%d.1", n))
		if err != nil {
			t.Fatalf("EvaluateAgent: %v", err)
		}
		withheld = append(withheld, lookup.AgentWithheld)
	}
	want := make([]bool, middleware.MaxAgentsPerAddress+1)
	want[middleware.MaxAgentsPerAddress] = true
	if !slices.Equal(withheld, want) {
		t.Errorf("withheld %v, want %v", withheld, want)
	}
}
