// Which plan tiers this run can observe, and the secret each one needs.
//
// A tier is observable only when its secret holds something non-empty. Actions
// interpolates a secret that does not exist to an EMPTY STRING rather than
// leaving the variable unset, and a client built with an empty key sends no
// authorization header at all, so an empty key runs as a second unauthenticated
// client and every comparison against it is vacuously true.

package integration

import (
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
)

// Ascending, one rung per plan tier. widens is what the rung promises against
// whichever observable rung sits below it: the first paid tier serves strictly
// more than no key; every paid plan answers the same fields, so a higher paid
// tier only keeps what the one under it serves. The free rung's key is on the
// free plan: its answer has every field while its organization's full answers
// for the UTC day last, and the basics after, so it promises nothing and is
// never the rung a later one is compared against.
//
// Field COUNTS are deliberately absent. Pinning "starter answers seven fields"
// turns a pricing change into a red SDK build; the relation between the tiers is
// what the client actually has to keep.
var rungs = []rung{
	{tier: "unauth", secret: "", widens: false},
	{tier: "free", secret: "VPNDETECTION_STAGING_KEY_FREE", widens: false},
	{tier: "starter", secret: "VPNDETECTION_STAGING_KEY_STARTER", widens: true},
	{tier: "scale", secret: "VPNDETECTION_STAGING_KEY_SCALE", widens: false},
	{tier: "max", secret: "VPNDETECTION_STAGING_KEY_MAX", widens: false},
}

type rung struct {
	tier   string
	secret string
	widens bool
}

func TestMain(m *testing.M) {
	var absent []string
	var present []string
	for _, r := range rungs {
		if r.skipReason() == "" {
			present = append(present, r.tier)
			continue
		}
		absent = append(absent, r.tier)
	}
	fmt.Printf("==> tiers with a key: %s\n", strings.Join(present, ", "))
	if len(absent) > 0 {
		notice(fmt.Sprintf("no staging key for %s: those tiers are skipped",
			strings.Join(absent, ", ")))
	}
	code := m.Run()
	removeTempDir()
	os.Exit(code)
}

func (r rung) key() string {
	if r.secret == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(r.secret))
}

// A reason, or the empty string when this tier can be exercised.
func (r rung) skipReason() string {
	if r.secret == "" || r.key() != "" {
		return ""
	}
	return fmt.Sprintf("%s is not set, so the %s tier cannot be exercised", r.secret, r.tier)
}

func unauthRung() rung {
	return rungs[0]
}

// A key on the free plan, whose organization's first lookups each UTC day answer
// every field.
func freeRung() rung {
	return rungs[1]
}

// The cheapest rung a batch can run on: POST /batch needs a paid plan.
func paidRung() rung {
	return rungs[2]
}

// The fields a tier serves: trial_expired marks a free key's answers, and no
// other, so it is not one.
func tierFields(raw map[string]any) map[string]any {
	fields := maps.Clone(raw)
	delete(fields, "trial_expired")
	return fields
}

func maxRung() rung {
	return rungs[len(rungs)-1]
}

func observableRungs() []rung {
	var open []rung
	for _, r := range rungs {
		if r.skipReason() == "" {
			open = append(open, r)
		}
	}
	return open
}

// The ladder needs two rungs to say anything. The unauthenticated one is always
// there, so this only fires when no tier secret at all is configured.
func ladderSkip() string {
	if len(observableRungs()) > 1 {
		return ""
	}
	return "no tier secret is set, so there is no ladder to compare"
}

// Surfaced on the workflow run itself, so a skip is visible without opening the
// log and reading to the end of it.
func notice(message string) {
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Printf("::notice title=Integration::%s\n", message)
		return
	}
	fmt.Printf("==> %s\n", message)
}
