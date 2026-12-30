package middleware_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

// Options are what an app logs at startup, and they hold the key.
func TestPrintedOptionsHoldNoKeyAndNoLogin(t *testing.T) {
	// As an adapter's Options does.
	type embedding struct{ middleware.Options[string] }
	type holding struct{ Middleware middleware.Options[string] }

	for _, base := range []string{
		"", "https://alice:s3cretpw@api.example.test", "https://s3crettoken@api.example.test",
		"https://alice:12/s3cretpw@api.example.test", "//alice:s3cretpw@api.example.test",
		"https://alice:s3cretpw@bad host",
		"https://alice:p@s3cret/pw@api.example.test", "https://alice:p@s3cret?pw@api.example.test",
		"https://alice:p@s3cret#pw@api.example.test",
		// A host left off, or an @ written as %40, leaves a password and no @.
		"https://alice:s3cretpw", "https://alice:s3cretpw%40api.example.test",
		"https://alice:12/s3cretpw%40api.example.test", "https://s3crettoken/x%40api.example.test",
	} {
		options := middleware.Options[string]{APIKey: "s3cretkey", BaseURL: base, Timeout: 3 * time.Second}
		var logged bytes.Buffer
		slog.New(slog.NewTextHandler(&logged, nil)).Info("starting", "options", options)
		said := []string{logged.String(), fmt.Sprint(options)}
		for _, value := range []any{options, &options, embedding{options}, holding{options}} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
				said = append(said, fmt.Sprintf(verb, value))
			}
		}
		for _, text := range said {
			if strings.Contains(text, "s3cret") {
				t.Errorf("base %q: printed %s", base, text)
			}
		}
	}
}

// The rest of the options still print.
func TestPrintedOptionsStillSayWhatTheyHold(t *testing.T) {
	options := middleware.Options[string]{
		APIKey: "s3cretkey", BaseURL: "https://alice:s3cretpw@api.example.test/v", Timeout: 3 * time.Second,
		FailClosed: true,
	}
	said := fmt.Sprintf("%+v", options)
	for _, want := range []string{"APIKey:[redacted]", "BaseURL:https://api.example.test/v", "Timeout:3s",
		"FailClosed:true"} {
		if !strings.Contains(said, want) {
			t.Errorf("printed %s, want it to say %s", said, want)
		}
	}
	// No key reads as none.
	if said := fmt.Sprintf("%+v", middleware.Options[string]{}); !strings.Contains(said, "APIKey: ") {
		t.Errorf("printed %s, want an empty APIKey", said)
	}
}

// A password of digits with the host left off reads as a port.
func TestPrintedOptionsHoldNoPasswordThatReadsAsAPort(t *testing.T) {
	for _, base := range []string{"https://alice:12345", "http://alice:12345/v1", "https://s3crettoken:443"} {
		said := fmt.Sprintf("%+v", middleware.Options[string]{BaseURL: base})
		if !strings.Contains(said, "BaseURL:[redacted]") {
			t.Errorf("base %q: printed %s", base, said)
		}
	}
	for _, base := range []string{
		"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "https://api.example.test:8443",
		"http://gateway",
	} {
		said := fmt.Sprintf("%+v", middleware.Options[string]{BaseURL: base})
		if !strings.Contains(said, "BaseURL:"+base) {
			t.Errorf("base %q: printed %s", base, said)
		}
	}
}
