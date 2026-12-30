package api

import (
	"fmt"
	"log/slog"
)

// The answers that carry a secret hide it when printed with fmt or log/slog.
// The field itself, and json.Marshal, keep it.

const hidden = "[redacted]"

// Format prints the key with its secret hidden.
func (k AccountCreatedApikey) Format(state fmt.State, verb rune) {
	// The same fields without these methods, or printing them would come back here.
	type apiKey AccountCreatedApikey
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), apiKey(k.redacted()))
}

// LogValue keeps the secret out of log/slog.
func (k AccountCreatedApikey) LogValue() slog.Value {
	type apiKey AccountCreatedApikey
	return slog.AnyValue(apiKey(k.redacted()))
}

func (k AccountCreatedApikey) redacted() AccountCreatedApikey {
	k.Key = mask(k.Key)
	return k
}

// Format prints the answer with its signing secret hidden.
func (r DeliveryDestinationResult) Format(state fmt.State, verb rune) {
	type result DeliveryDestinationResult
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), result(r.redacted()))
}

// LogValue keeps the signing secret out of log/slog.
func (r DeliveryDestinationResult) LogValue() slog.Value {
	type result DeliveryDestinationResult
	return slog.AnyValue(result(r.redacted()))
}

func (r DeliveryDestinationResult) redacted() DeliveryDestinationResult {
	r.SigningSecret = maskPointer(r.SigningSecret)
	return r
}

// Format prints the answer with the secret hidden.
func (s DeliverySecret) Format(state fmt.State, verb rune) {
	type secret DeliverySecret
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), secret(s.redacted()))
}

// LogValue keeps the secret out of log/slog.
func (s DeliverySecret) LogValue() slog.Value {
	type secret DeliverySecret
	return slog.AnyValue(secret(s.redacted()))
}

func (s DeliverySecret) redacted() DeliverySecret {
	s.Secret = mask(s.Secret)
	return s
}

// Format prints the answer with the new secret hidden.
func (s DeliveryRotatedSecret) Format(state fmt.State, verb rune) {
	type rotated DeliveryRotatedSecret
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), rotated(s.redacted()))
}

// LogValue keeps the new secret out of log/slog.
func (s DeliveryRotatedSecret) LogValue() slog.Value {
	type rotated DeliveryRotatedSecret
	return slog.AnyValue(rotated(s.redacted()))
}

func (s DeliveryRotatedSecret) redacted() DeliveryRotatedSecret {
	s.SigningSecret = maskPointer(s.SigningSecret)
	return s
}

func mask(secret string) string {
	if secret == "" {
		return ""
	}
	return hidden
}

func maskPointer(secret *string) *string {
	if secret == nil {
		return nil
	}
	shown := mask(*secret)
	return &shown
}
