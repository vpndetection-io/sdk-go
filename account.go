package vpndetection

import (
	"context"
	"time"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// APIKeysAPI makes API keys no wider than the client's own, and rotates or
// revokes that one. Reached through Client.APIKeys.
//
// Every call needs a key with the apikeys.create scope: in the console, under
// API, Keys, tick "Make narrower keys" on it. Every call is sent once: a repeated
// create is a second key, and after a rotation the key that asked no longer
// works. After a network or server error, look at your keys in the console.
type APIKeysAPI struct {
	api *api.ClientWithResponses
}

// APIKeyRequest is the key Create asks for. A zero field is left out, and an
// empty slice that is not nil is sent.
//
// With Expires nil and NeverExpires false, the new key ends when the key asking
// for it does.
type APIKeyRequest struct {
	Name string
	// AllowedScopes is what the key may do, each a scope the asking key has.
	AllowedScopes []string
	// AllowedCIDRs is the addresses it may be used from.
	AllowedCIDRs []string
	// Expires is when the key stops working. Setting it and NeverExpires is a
	// bad_request.
	Expires *time.Time
	// NeverExpires asks for a key that never ends, sending expires as null.
	NeverExpires bool
}

// CreatedAPIKey is a new or rotated key. Key is its secret, which is what a
// client is built with: save it at once. Printing the value, with fmt or
// log/slog, hides it, and json.Marshal keeps it.
type CreatedAPIKey = api.AccountCreatedApikey

// Create makes an API key. One asking for more than the client's own has is a
// bad_request *Error whose Errors names what.
func (a *APIKeysAPI) Create(ctx context.Context, r APIKeyRequest) (*CreatedAPIKey, error) {
	if r.Expires != nil && r.NeverExpires {
		return nil, &Error{Kind: KindBadRequest, Message: "set Expires or NeverExpires, not both"}
	}
	m := members{}
	m.put("name", r.Name, r.Name != "")
	m.put("allowed_scopes", r.AllowedScopes, r.AllowedScopes != nil)
	m.put("allowed_cidrs", r.AllowedCIDRs, r.AllowedCIDRs != nil)
	m.put("expires", r.Expires, r.Expires != nil || r.NeverExpires)
	body, err := m.body()
	if err != nil {
		return nil, err
	}
	return decodeAnswer[CreatedAPIKey](a.api.AccountCreateApikeyWithBody(ctx, jsonContentType, body))
}

// RotateSelf gives the client's own key a new secret. The one this client holds
// stops working within seconds, so save the new one and build a new client.
func (a *APIKeysAPI) RotateSelf(ctx context.Context) (*CreatedAPIKey, error) {
	return decodeAnswer[CreatedAPIKey](a.api.AccountRotateSelf(ctx))
}

// RevokeSelf ends the client's own key for good. The keys it made go on working.
func (a *APIKeysAPI) RevokeSelf(ctx context.Context) error {
	_, err := decodeAnswer[api.AccountRc](a.api.AccountRevokeSelf(ctx))
	return err
}

// BillingAPI is the plans on sale, reached through Client.Billing.
type BillingAPI struct {
	api     *api.ClientWithResponses
	retries int
}

// The billing shapes, re-exported so a consumer never has to name an internal
// package.
type (
	BillingPlans         = api.BillingPlans
	BillingPlan          = api.BillingPlan
	BillingPrice         = api.BillingPrice
	BillingCurrentPlan   = api.BillingOrgPlan
	BillingScheduledPlan = api.BillingScheduledPlan
)

// Plans is the plans on sale and the one your organization is on. Each price
// may carry a payment link for whoever looks after your billing; nothing here
// spends money. Any API key can ask, whatever its scopes.
func (b *BillingAPI) Plans(ctx context.Context) (*BillingPlans, error) {
	return withRetry(ctx, b.retries, func() (*BillingPlans, error) {
		return decodeAnswer[BillingPlans](b.api.BillingPlans(ctx))
	})
}
