package vpndetection

import (
	"net/http"
	"strings"
	"testing"
)

// A batch entry's error is logged, and what was passed as an address can be
// anything, so no entry's error repeats it.
func TestABatchEntrysErrorRepeatsNoCallerText(t *testing.T) {
	const typed = "s3cret typed where an address goes"
	for _, body := range []string{
		`{"results":{},"errors":{}}`,
		`{"results":{"` + typed + `":7},"errors":{}}`,
		`{"results":{},"errors":{"` + typed + `":7}}`,
	} {
		transport := &fixedTransport{status: http.StatusOK, contentType: "application/json", body: body}
		answers, err := fixedClient(t, transport).LookupBatch(t.Context(), []string{typed})
		if err != nil {
			t.Fatal(err)
		}
		failed := answers[typed].Err
		if failed == nil || strings.Contains(failed.Error(), "s3cret") {
			t.Errorf("%s: %v", body, failed)
		}
	}
}
