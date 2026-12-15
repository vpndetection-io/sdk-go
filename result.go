package vpndetection

import (
	"github.com/oapi-codegen/runtime/types"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// The wire shapes a lookup answers with, re-exported so a consumer never has to
// name an internal package.
type (
	LookupResponse    = api.LookupResponse
	VpnDetail         = api.VpnDetail
	ClassDetail       = api.ClassDetail
	ProxyDetail       = api.ProxyDetail
	IspproxyDetail    = api.IspproxyDetail
	PubproxyDetail    = api.PubproxyDetail
	CarrierDetail     = api.CarrierDetail
	SatelliteDetail   = api.SatelliteDetail
	SSHDetail         = api.SSHDetail
	SMTPDetail        = api.SMTPDetail
	WebDetail         = api.WebDetail
	DNSResolverDetail = api.DNSResolverDetail
	BitTorrentDetail  = api.BitTorrentDetail
	// BotDetail is whose bot uses the address, on a paid plan: its operator,
	// its bots as their user agents name them, what they do, and whether the
	// operator vouches for the address. Empty when IsBot is false.
	BotDetail = api.BotDetail
	// Location is where the address is, on every answer, with or without a
	// key. The finer members, Region down to AccuracyRadius, are a paid plan's.
	Location = api.Location
	// Asn is the AS announcing the address, on every answer, with or without a
	// key: Asn is 0 where none does. Its Type, the kind of network, is a paid
	// plan's, and is nil on the free plan.
	Asn = api.Asn
	// Company is who uses the address, on a paid plan.
	Company = api.Company
	// AbuseContact is where to report abuse from the address, on a paid plan.
	AbuseContact = api.AbuseContact
	// Date is a calendar date with no time of day, as `last_seen` and
	// `first_seen` carry.
	Date = types.Date
	// UserAgentVerdict is whose bot the user agent sent with a lookup names,
	// and whether this address bears that out. Only an answer to a lookup
	// sent with UserAgent carries one, on a plan that answers it.
	UserAgentVerdict = api.UserAgentVerdict
	// Verdict is UserAgentVerdict.Verdict: VerdictVerified, VerdictSpoofed,
	// VerdictUnverifiable or VerdictNotBot.
	Verdict = api.UserAgentVerdictVerdict
)

// The verdicts a UserAgentVerdict carries.
const (
	// VerdictVerified is an agent whose operator vouches for this address as it.
	VerdictVerified = api.Verified
	// VerdictSpoofed is a bot whose operator does not vouch for this address,
	// or an address that posed as the bot before.
	VerdictSpoofed = api.Spoofed
	// VerdictUnverifiable is a bot no published list or registered space can
	// confirm.
	VerdictUnverifiable = api.Unverifiable
	// VerdictNotBot is a browser, an app or a script.
	VerdictNotBot = api.NotBot
)

// Result is what a lookup answers.
//
// A pointer member is one the answer does not carry: your plan does not
// include it. It never means "we could not check", so nil and false are
// genuinely different answers: nil is "not in this answer", false is "checked,
// and no". BoolValue collapses the two for callers who only want to know
// whether an address is flagged. IsVpn and Asn.Type are pointers too, so an
// answer that leaves either out never reads as "not a VPN" or as an empty AS
// type. The same holds inside a shared object, so Location.City is nil on a
// free key, whose answer has the country alone.
//
// A detail object that is present but empty means the flag above it is false. A
// populated one always carries every one of its keys, empty values included.
// Web is a list of the services seen, empty when IsWeb is false.
type Result struct {
	// The answer as it was served, with the wire's own optionality intact. Its
	// fields are promoted, so r.IsVpn and r.Vpn read straight off the Result.
	LookupResponse

	// True for reserved space (private, loopback, documentation and the like),
	// which this package answers locally without a request. A served answer
	// carries the API's own is_bogon, and this reads it.
	IsBogon bool `json:"is_bogon"`
}

// BoolValue returns the value of the bool pointer passed in, or false if the
// pointer is nil.
//
// Go has no `??`, so this is how a caller who only wants to know whether an
// address is flagged reads a tier-gated member: BoolValue(r.IsHosting). Read
// the pointer itself wherever absent and false must be told apart, which is the
// whole reason these are pointers. Same name and behavior as stripe-go's
// helper of the same name, so it should already be familiar.
func BoolValue(v *bool) bool {
	if v != nil {
		return *v
	}
	return false
}
