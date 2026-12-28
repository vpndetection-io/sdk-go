package vpndetection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const pathLink = "/api/v1/database/download"

func redirectingTo(t *testing.T, location string) *Client {
	t.Helper()
	stub := newStub(map[string]stubRoute{
		pathLink: {status: http.StatusFound, headers: map[string]string{"Location": location}},
	})
	return newTestClient(t, stub, WithRetries(0))
}

func assertNoSignature(t *testing.T, err error) {
	t.Helper()
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if shown := fmt.Sprintf("%v %+v", cause, cause); strings.Contains(shown, "secretsignature") {
			t.Errorf("the link reached the error: %s", shown)
		}
	}
}

// A download link's query is a signature, so no failure prints it, nor keeps it
// in an error an app can unwrap: through v6.2.3 a refused connection printed the
// whole link, and so did a Location net/http could not parse.
func TestAFailedDownloadNeverPrintsTheLink(t *testing.T) {
	const signature = "?X-Amz-Signature=secretsignature"
	cases := map[string]string{
		"refused":          "http://127.0.0.1:1/files/bogon_ip_v1.csv.gz" + signature,
		"unparseable":      "http://[bad/files/x" + signature,
		"unparseable path": "http://127.0.0.1:1/%zz" + signature,
	}
	for name, location := range cases {
		t.Run(name, func(t *testing.T) {
			client := redirectingTo(t, location)
			// The transfer goes over a real client, which makes the errors an app sees.
			client.Database.transfer = &http.Client{}

			_, err := client.Database.DownloadBytes(t.Context(), "bogon_ip_v1", FormatCSVGZ)

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != KindNetwork {
				t.Fatalf("error was %v, want a network *Error", err)
			}
			assertNoSignature(t, err)
		})
	}
}

// A transport of the app's own, a retrying client's say, may put the link in the
// error it returns. That one is not printed either, and errors.Is still answers.
func TestATransportsOwnErrorNeverPrintsTheLink(t *testing.T) {
	client := redirectingTo(t, "http://s3.example.test/files/x?X-Amz-Signature=secretsignature")
	client.Database.transfer = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("GET %s giving up after 3 attempts: %w", req.URL, &url.Error{
			Op: "Get", URL: req.URL.String(), Err: context.DeadlineExceeded,
		})
	})}

	_, err := client.Database.DownloadBytes(t.Context(), "bogon_ip_v1", FormatCSVGZ)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v, want context.DeadlineExceeded", err)
	}
	var timeout interface{ Timeout() bool }
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("error %v, want one that reads as a timeout", err)
	}
	assertNoSignature(t, err)
}

// Without the link the error still names the host, and still says why.
func TestAFailedDownloadNamesTheHostAndKeepsItsCause(t *testing.T) {
	client := redirectingTo(t, "http://s3.example.test/files/x?X-Amz-Signature=secretsignature")
	ctx, cancel := context.WithCancel(t.Context())
	client.Database.transfer = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		return nil, context.Canceled
	})}

	_, err := client.Database.DownloadBytes(ctx, "bogon_ip_v1", FormatCSVGZ)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v, want context.Canceled", err)
	}
	var failed *url.Error
	if !errors.As(err, &failed) || failed.URL != "http://s3.example.test" {
		t.Errorf("error %v, want a *url.Error naming the host alone", err)
	}
}

// A link is handed back only whole, its scheme and host named: anything else
// means something only to whoever resolves it, which the caller handed the link
// cannot. Refused as an empty Location is.
func TestOnlyAWholeHTTPLinkIsHandedBack(t *testing.T) {
	const signed = "?X-Amz-Signature=secretsignature"
	ask := func(location string) (string, int, error) {
		stub := newStub(map[string]stubRoute{
			pathLink: {status: http.StatusFound, headers: map[string]string{"Location": location}},
		})
		client := newTestClient(t, stub, WithRetries(1))
		link, err := client.Database.DownloadURL(t.Context(), "bogon_ip_v1", FormatCSVGZ)
		return link, stub.count(), err
	}

	for _, location := range []string{
		"/dl/x" + signed, "//s3.example.test/x" + signed, "x" + signed, "dl/x" + signed, "http:x" + signed,
		"https:/x" + signed, "https:///x" + signed, "http://:80/x" + signed, "ftp://s3.example.test/x" + signed,
	} {
		link, asked, err := ask(location)
		var apiErr *Error
		if link != "" || !errors.As(err, &apiErr) || apiErr.Kind != KindServerError ||
			apiErr.StatusCode != http.StatusFound {
			t.Errorf("%s: handed back %q and %v, want a server_error", location, link, err)
			continue
		}
		if asked != 2 {
			t.Errorf("%s: asked %d time(s), want it retried once", location, asked)
		}
		assertNoSignature(t, err)
	}

	for _, location := range []string{
		"https://s3.example.test/x" + signed, "HTTP://s3.example.test:9000/x" + signed,
		"http://[::1]:9000/x" + signed,
	} {
		if link, _, err := ask(location); err != nil || link != location {
			t.Errorf("%s: handed back %q and %v, want it as served", location, link, err)
		}
	}
}
