// Conditions New refuses, naming the member.

package middleware_test

import (
	"strings"
	"testing"

	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

func refused(t *testing.T, condition middleware.BlockCondition, words ...string) {
	t.Helper()
	_, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BlockCondition: middleware.Conditions{condition},
	}, func(string) string { return "146.70.116.130" })
	if err == nil {
		t.Errorf("New accepted %v", condition)
		return
	}
	for _, word := range words {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("%v: the error lacks %q: %v", condition, word, err)
		}
	}
}

func TestABoundWrittenAsAMapIsRefused(t *testing.T) {
	for _, hits := range []any{
		middleware.BlockCondition{"gte": 5},
		middleware.BlockCondition{"gt": 1, "lt": 9},
		map[string]any{"lte": 5},
		map[string]int{"gte": 5},
	} {
		refused(t, middleware.BlockCondition{"resproxy": middleware.BlockCondition{"hits": hits}},
			"resproxy.hits", "middleware.Gte(5)")
	}
}

// Inside a list, a condition with no term left matched every object, so every
// request that had one was blocked.
func TestAListHoldingAConditionThatConstrainsNothingIsRefused(t *testing.T) {
	for _, term := range []middleware.BlockCondition{{}, {"country": nil}, {"country": false}} {
		for _, list := range []any{
			middleware.AnyOf(term),
			[]any{middleware.BlockCondition{"country": "US"}, term},
			[]middleware.BlockCondition{term},
		} {
			refused(t, middleware.BlockCondition{"location": list}, "location", "constraining nothing")
		}
	}
}
