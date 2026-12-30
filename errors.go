package vpndetection

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrorKind says why a request failed.
//
// KindRateLimited and KindQuotaExceeded both arrive as HTTP 429 and are NOT the
// same thing. A rate limit is the API protecting itself, carries Retry-After,
// and retrying works. A spent quota carries no such header and retrying will
// not help until the quota resets (or, for a paid key's overage cap, until it
// is raised). The header is what distinguishes them, except that a call other
// than a lookup is also told when to try again by a retry_after in the refusal,
// which makes it a rate limit too.
//
// KindQuotaExceeded is also what an answer with CapReached true (none is today)
// raises, as a *CappedError with status 200 that unwraps to an *Error carrying
// the answer as Error.Result.
type ErrorKind string

const (
	KindBadRequest    ErrorKind = "bad_request"
	KindUnauthorized  ErrorKind = "unauthorized"
	KindForbidden     ErrorKind = "forbidden"
	KindRateLimited   ErrorKind = "rate_limited"
	KindQuotaExceeded ErrorKind = "quota_exceeded"
	KindServerError   ErrorKind = "server_error"
	KindNetwork       ErrorKind = "network"
)

// Error is what every failure from this package unwraps to. Recover it with
// errors.As and branch on Kind.
type Error struct {
	Kind ErrorKind
	// Message is the API's own explanation, or a transport failure's text.
	Message string
	// StatusCode is the HTTP status, or 0 when no response was received.
	StatusCode int
	// RetryAfter is how long the server asked us to wait. Zero when it did not
	// ask, or asked for no time at all. On a 429 the Kind tells a spent quota,
	// which names no time to try again, from a rate limit.
	RetryAfter time.Duration
	// Result is the answer a lookup raised KindQuotaExceeded for because its
	// CapReached is true. Nil on every other error.
	Result *Result

	// Errors names what an account call was refused for, field by field, such as
	// url:BAD_URL or allowed_scopes:delivery.manage. Nil when the API named none.
	Errors []string
	// Limit is how many you may have, on a LIMIT_REACHED refusal. Zero otherwise.
	Limit int

	cause error
	// Set where no call waits the refusal out by itself: a TOO_SOON, or a time
	// to try again read from the body, either of which can be an hour away.
	handBack bool
}

func (e *Error) Error() string {
	message := e.Message
	if len(e.Errors) > 0 {
		message += " (" + strings.Join(e.Errors, ", ") + ")"
	}
	if e.StatusCode == 0 {
		return fmt.Sprintf("vpndetection: %s: %s", e.Kind, message)
	}
	return fmt.Sprintf("vpndetection: %s (HTTP %d): %s", e.Kind, e.StatusCode, message)
}

// Retryable reports whether retrying this exact request could succeed.
func (e *Error) Retryable() bool {
	switch e.Kind {
	case KindRateLimited, KindServerError, KindNetwork:
		return true
	}
	return false
}

func (e *Error) Unwrap() error {
	return e.cause
}

func errorFromResponse(status int, header http.Header, body []byte) *Error {
	refusal := classify(status, header, body)
	refusal.readMembers(body)
	return refusal
}

// refusedCall is errorFromResponse for every call but a lookup: a 429 whose body
// says when to try again is a rate limit, with or without a Retry-After, which
// wins where there is one.
func refusedCall(status int, header http.Header, body []byte) *Error {
	refusal := errorFromResponse(status, header, body)
	if status != http.StatusTooManyRequests || refusal.Kind == KindRateLimited {
		return refusal
	}
	var members struct {
		Rc         any `json:"rc"`
		RetryAfter any `json:"retry_after"`
	}
	if json.Unmarshal(body, &members) != nil {
		return refusal
	}
	// A TOO_SOON is a wait whether or not it says how long, never a spent quota.
	if members.Rc == "TOO_SOON" {
		refusal.Kind = KindRateLimited
	}
	text, _ := members.RetryAfter.(string)
	spelled, ok := rfc3339(text)
	if !ok {
		return refusal
	}
	if when, err := time.Parse(time.RFC3339Nano, spelled); err == nil {
		refusal.Kind, refusal.RetryAfter = KindRateLimited, max(0, time.Until(when))
		refusal.handBack = true
	}
	return refusal
}

// The members a refusal may carry beside its code. One that is missing or of
// another type is left unread: it never fails the error or changes its Kind.
func (e *Error) readMembers(body []byte) {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return
	}
	var code string
	var named []string
	var limit int
	if json.Unmarshal(members["rc"], &code) == nil {
		e.handBack = code == "TOO_SOON"
	}
	if json.Unmarshal(members["errors"], &named) == nil {
		e.Errors = named
	}
	if json.Unmarshal(members["limit"], &limit) == nil {
		e.Limit = limit
	}
}

func classify(status int, header http.Header, body []byte) *Error {
	message := messageOf(body)
	if message == "" {
		message = fmt.Sprintf("request failed with status %d", status)
	}
	retryAfter, asked := parseRetryAfter(header.Get("Retry-After"))

	switch status {
	case http.StatusTooManyRequests:
		// Present means transient, absent means a quota is spent. Nothing
		// else in the response separates the two.
		if !asked {
			return &Error{Kind: KindQuotaExceeded, Message: message, StatusCode: status}
		}
		return &Error{
			Kind: KindRateLimited, Message: message, StatusCode: status, RetryAfter: retryAfter,
		}
	case http.StatusBadRequest:
		return &Error{Kind: KindBadRequest, Message: message, StatusCode: status}
	case http.StatusUnauthorized:
		return &Error{Kind: KindUnauthorized, Message: message, StatusCode: status}
	case http.StatusForbidden:
		return &Error{Kind: KindForbidden, Message: message, StatusCode: status}
	}
	// Any other 4xx is a CLIENT error. Falling through to the server_error
	// default would make it retryable, so a bad dataset ID would be retried
	// twice before failing. Only 5xx and transport failures are worth a retry.
	if status < http.StatusInternalServerError {
		return &Error{Kind: KindBadRequest, Message: message, StatusCode: status}
	}
	return &Error{Kind: KindServerError, Message: message, StatusCode: status}
}

// CappedError is what a lookup returns for an answer whose CapReached is true.
// The API answers none that way today: a key past its organization's quota is
// refused with a 429, a KindQuotaExceeded *Error. Were one to, this error holds
// the answer, so a program does not run on reading answers without the fields
// it was built on.
//
// It unwraps to an *Error of KindQuotaExceeded, status 200, never retried, whose
// Result is the same answer, so errors.As finds either one. No option turns it
// off.
type CappedError struct {
	// Result is the answer the API gave, as the call would have returned it.
	Result *Result

	err *Error
}

func (e *CappedError) Error() string {
	return e.err.Error()
}

// Retryable is always false: a retry is answered the same until the
// organization's quota resets or its plan or overage cap changes.
func (e *CappedError) Retryable() bool {
	return false
}

func (e *CappedError) Unwrap() error {
	return e.err
}

// What every answer with CapReached true raises, whether it came fresh or from
// the cache: a caller reading it as if it were the whole answer would run on
// without noticing.
func cappedAnswer(result *Result) *CappedError {
	return &CappedError{
		Result: result,
		err: &Error{
			Kind:       KindQuotaExceeded,
			Message:    "the organization's quota is used up; this answer has the basics",
			StatusCode: http.StatusOK,
			Result:     result,
		},
	}
}

// Raises a capped answer and hands any other back as it came.
func raiseCapped(result *Result, err error) (*Result, error) {
	if err == nil && BoolValue(result.CapReached) {
		return nil, cappedAnswer(result)
	}
	return result, err
}

// A 2xx the call cannot read as its answer. It is the server's fault rather than
// the caller's, so it is retried like any 5xx, and it carries the status.
func unreadable(status int, message string) *Error {
	return &Error{Kind: KindServerError, Message: message, StatusCode: status}
}

// A failure with no response of its own: a refused connection, a timeout, a
// canceled context, or a body the client could not decode. All are worth
// another attempt, and the cause is kept so errors.Is still sees it.
func errorFromTransport(err error) *Error {
	return &Error{Kind: KindNetwork, Message: err.Error(), cause: err}
}

// A per-entry failure inside a successful batch: the status the single lookup
// would have answered, and its message, with no headers at all - so a 429 here
// is a spent quota, which is the only kind the API puts in an entry.
func errorFromEntry(status int, message string) *Error {
	body, _ := json.Marshal(map[string]string{"error": message})
	return errorFromResponse(status, http.Header{}, body)
}

// The two APIs behind this host answer with different envelopes: the lookup
// endpoint uses `error`, the database endpoints use `rc`. Both are read here so
// a caller never has to know which one they hit.
func messageOf(body []byte) string {
	var envelope struct {
		Error string `json:"error"`
		Rc    string `json:"rc"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return ""
	}
	if envelope.Error != "" {
		return envelope.Error
	}
	return envelope.Rc
}

// The wait a Retry-After asks for, and whether it holds one at all: 0, or a
// date already past, asks for no wait and is still a throttle.
func parseRetryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	// Seconds are digits alone: ParseInt would also take a sign, and read +1
	// as a second.
	if strings.Trim(value, "0123456789") == "" {
		// Saturated rather than wrapped: 2^63 - 1 seconds multiplied out
		// wrapped to -1s, and 18446744074 to 290ms. Digits past an int64 fail
		// to parse, and ask for as long.
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seconds > math.MaxInt64/int64(time.Second) {
			return math.MaxInt64, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	// The header also permits an HTTP date, in GMT. http.ParseTime reads RFC
	// 850's form with any zone, so through v5.9.0 a date in PST was waited out
	// as if it were GMT.
	for _, layout := range httpDateLayouts {
		if when, err := time.Parse(layout, value); err == nil {
			return max(0, time.Until(when)), true
		}
	}
	return 0, false
}

// RFC 9110's three HTTP date forms, each in GMT: the IMF-fixdate, RFC 850's
// and asctime's, which carries no zone at all.
var httpDateLayouts = []string{http.TimeFormat, "Monday, 02-Jan-06 15:04:05 GMT", time.ANSIC}
