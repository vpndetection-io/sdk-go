// A capped answer can change as soon as the organization's day, plan or cap
// does, so it is cached for a minute at most rather than for the client's TTL,
// and raises quota_exceeded on every hit. Only cap_reached shortens it.

package vpndetection

import (
	"errors"
	"maps"
	"sync"
	"testing"
	"time"
)

// 45.83.91.3 carries a member no longer in the API, which must not shorten the
// answer's life as the free plan's trial_expired did.
var cacheLifeFlags = map[string]map[string]any{
	"45.83.91.1": nil,
	"45.83.91.2": {"cap_reached": false},
	"45.83.91.3": {"trial_expired": true},
	"45.83.91.4": {"cap_reached": true},
}

func assertCapped(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Kind != KindQuotaExceeded || apiErr.Result == nil {
		t.Errorf("%s: error = %v, want quota_exceeded carrying the answer", what, err)
	}
}

func cacheLifeStub() *stubTransport {
	routes := make(map[string]stubRoute, len(cacheLifeFlags))
	for ip, flags := range cacheLifeFlags {
		body := map[string]any{"ip": ip, "is_vpn": false}
		maps.Copy(body, flags)
		routes[ip] = stubRoute{body: body}
	}
	return newStub(routes)
}

func TestEachAnswerIsCachedAsLongAsItsFlagsAllow(t *testing.T) {
	cases := []struct {
		ip        string
		ttl, want time.Duration
	}{
		{"45.83.91.1", time.Hour, time.Hour},
		{"45.83.91.2", time.Hour, time.Hour},
		{"45.83.91.3", time.Hour, time.Hour},
		{"45.83.91.4", time.Hour, time.Minute},
		{"45.83.91.3", 5 * time.Second, 5 * time.Second},
		{"45.83.91.4", 5 * time.Second, 5 * time.Second},
		{"45.83.91.1", 5 * time.Second, 5 * time.Second},
	}
	for _, how := range []string{"Lookup", "LookupBatch"} {
		for _, tc := range cases {
			client := newTestClient(t, cacheLifeStub(), WithCache(100, tc.ttl))

			before := time.Now()
			var err error
			if how == "Lookup" {
				_, err = client.Lookup(t.Context(), tc.ip)
				if tc.ip == "45.83.91.4" {
					assertCapped(t, how, err)
					err = nil
				}
			} else {
				var answers map[string]BatchResult
				answers, err = client.LookupBatch(t.Context(), []string{tc.ip, "45.83.91.1"})
				if tc.ip == "45.83.91.4" {
					assertCapped(t, how, answers[tc.ip].Err)
				}
			}
			after := time.Now()
			if err != nil {
				t.Fatalf("%s(%s): %v", how, tc.ip, err)
			}

			held, ok := client.cache.lru.Peek(answerKey{ip: tc.ip})
			if !ok {
				t.Fatalf("%s: %s under a %s TTL was not cached", how, tc.ip, tc.ttl)
			}
			if held.expires.Before(before.Add(tc.want)) || held.expires.After(after.Add(tc.want)) {
				t.Errorf("%s: %s under a %s TTL expires %s after the call, want %s",
					how, tc.ip, tc.ttl, held.expires.Sub(before), tc.want)
			}
		}
	}
}

func TestACappedAnswerIsStillCachedSoARepeatSendsNothing(t *testing.T) {
	stub := cacheLifeStub()
	client := newTestClient(t, stub)

	_, err := client.Lookup(t.Context(), "45.83.91.4")
	assertCapped(t, "Lookup", err)
	_, err = client.Lookup(t.Context(), "45.83.91.4")
	assertCapped(t, "Lookup again", err)
	if stub.count() != 1 {
		t.Errorf("issued %d request(s), want 1", stub.count())
	}
}

func TestACappedAnswerPastItsLifeIsAskedForAgain(t *testing.T) {
	stub := cacheLifeStub()
	client := newTestClient(t, stub)

	_, err := client.Lookup(t.Context(), "45.83.91.4")
	assertCapped(t, "Lookup", err)
	held, _ := client.cache.lru.Peek(answerKey{ip: "45.83.91.4"})
	held.expires = time.Now().Add(-time.Millisecond)
	client.cache.lru.Add(answerKey{ip: "45.83.91.4"}, held)
	_, err = client.Lookup(t.Context(), "45.83.91.4")
	assertCapped(t, "Lookup past its life", err)
	if stub.count() != 2 {
		t.Errorf("issued %d request(s), want 2 - a stale answer was served", stub.count())
	}
}

// The shorter life changes how long an answer is held, never how a miss is
// served: concurrent misses for a capped answer still share one request, and
// each raises.
func TestConcurrentMissesForACappedAnswerShareOneRequest(t *testing.T) {
	stub := cacheLifeStub()
	stub.delay = 200 * time.Millisecond
	client := newTestClient(t, stub)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, err := client.Lookup(t.Context(), "45.83.91.4")
			assertCapped(t, "a caller", err)
		})
	}
	wg.Go(func() {
		answers, err := client.LookupBatch(t.Context(), []string{"45.83.91.4"})
		if err != nil {
			t.Errorf("the batch: %v", err)
		}
		assertCapped(t, "the batch's entry", answers["45.83.91.4"].Err)
	})
	wg.Wait()

	if n := stub.count(); n != 1 {
		t.Errorf("20 lookups and a batch of one address sent %d requests, want 1", n)
	}
}
