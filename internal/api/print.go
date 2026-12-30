package api

// Written by hand, beside the generated file: the account answers that hold a
// secret print it hidden, with fmt or log/slog. The members still read as
// served, and json.Marshal keeps them.

import (
	"fmt"
	"log/slog"
)

const hidden = "[redacted]"

// Format prints the answer with the key hidden.
func (k AccountCreatedApikey) Format(state fmt.State, verb rune) {
	// The same fields without these methods, or printing them would come back here.
	type createdKey AccountCreatedApikey
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), createdKey(k.redacted()))
}

// LogValue keeps the key out of log/slog.
func (k AccountCreatedApikey) LogValue() slog.Value {
	type createdKey AccountCreatedApikey
	return slog.AnyValue(createdKey(k.redacted()))
}

func (k AccountCreatedApikey) redacted() AccountCreatedApikey {
	if k.Key != "" {
		k.Key = hidden
	}
	return k
}

// Format prints the answer with the signing secret and the values under Setup
// hidden, their names kept.
func (r DeliveryDestinationResult) Format(state fmt.State, verb rune) {
	type destinationResult DeliveryDestinationResult
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), destinationResult(r.redacted()))
}

// LogValue keeps the same out of log/slog.
func (r DeliveryDestinationResult) LogValue() slog.Value {
	type destinationResult DeliveryDestinationResult
	return slog.AnyValue(destinationResult(r.redacted()))
}

func (r DeliveryDestinationResult) redacted() DeliveryDestinationResult {
	if r.SigningSecret != nil {
		shown := hidden
		r.SigningSecret = &shown
	}
	if r.Setup != nil {
		setup := make(map[string]interface{}, len(r.Setup))
		for name := range r.Setup {
			setup[name] = hidden
		}
		r.Setup = setup
	}
	return r
}
