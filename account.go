package vpndetection

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

// Nullable is a request member the API reads three ways: left out, which the
// zero value is, sent with a value (Set), or sent as null (Null).
type Nullable[T any] struct {
	value T
	state nullableState
}

// Set is a Nullable sent with value.
func Set[T any](value T) Nullable[T] {
	return Nullable[T]{value: value, state: nullableSet}
}

// Null is a Nullable sent as null.
func Null[T any]() Nullable[T] {
	return Nullable[T]{state: nullableNull}
}

// IsZero reports whether the member is left out, which is how encoding/json
// reads it under omitzero.
func (n Nullable[T]) IsZero() bool {
	return n.state == nullableLeftOut
}

// MarshalJSON writes the value, or null where there is none.
func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	if n.state != nullableSet {
		return []byte("null"), nil
	}
	return json.Marshal(n.value)
}

type nullableState uint8

const (
	nullableLeftOut nullableState = iota
	nullableSet
	nullableNull
)

const jsonContentType = "application/json"

// The body of an account call. What the encoder says of a request it cannot
// write is not repeated, since a request may hold a secret.
func requestBody(request any) (io.Reader, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, &Error{Kind: KindBadRequest, Message: "the request could not be written as JSON"}
	}
	return bytes.NewReader(body), nil
}

var uuidForm = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// An ID goes in the path, so nothing but a UUID is sent: "", ".." or a slash
// would reach another call.
func checkID(id string) error {
	if !uuidForm.MatchString(id) {
		return &Error{Kind: KindBadRequest, Message: "an ID is a UUID, as List or ListAlerts returns it"}
	}
	return nil
}

// A message ID goes into the path escaped, which leaves a dot segment as it is,
// and a server may read an escaped / as a separator, so neither is sent.
func checkMessageID(id string) error {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "/") {
		return &Error{Kind: KindBadRequest, Message: `a message ID must not be empty, "." or "..", or hold a /`}
	}
	return nil
}
