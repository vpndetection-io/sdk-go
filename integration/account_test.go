// The account calls with the tier keys, none of which holds a delivery or a
// usage right.

package integration

import (
	"errors"
	"testing"

	vpndetection "github.com/vpndetection-io/sdk-go/v6"
)

func TestATierKeyReadsThePlansAndNoDeliveryOrUsage(t *testing.T) {
	ran := false
	for _, r := range observableRungs() {
		if r.key() == "" {
			continue
		}
		ran = true
		client, err := vpndetection.New(vpndetection.WithAPIKey(r.key()), vpndetection.WithBaseURL(staging))
		if err != nil {
			t.Fatal(err)
		}
		plans, err := client.Billing.Plans(t.Context())
		if err != nil || len(plans.Plans) == 0 || plans.Current.Key == "" {
			t.Errorf("%s: plans: %+v %v", r.tier, plans, err)
		}
		_, deliveries := client.Delivery.List(t.Context())
		_, usage := client.Usage.Series(t.Context(), vpndetection.UsageOptions{})
		for call, err := range map[string]error{"Delivery.List": deliveries, "Usage.Series": usage} {
			var refused *vpndetection.Error
			if !errors.As(err, &refused) || refused.Kind != vpndetection.KindForbidden {
				t.Errorf("%s: %s = %v, want forbidden", r.tier, call, err)
			}
		}
	}
	if !ran {
		t.Skip("no tier has a key")
	}
}
