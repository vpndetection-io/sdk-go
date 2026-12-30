package vpndetection

import (
	"context"
	"io"
	"time"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// UsageAPI is your organization's requests and the alerts on them, reached
// through Client.Usage.
//
// Series and Top need a key with the usage.read scope: in the console, under
// API, Keys, tick "See usage" on it. CreateAlert, UpdateAlert and DeleteAlert
// need alerts.manage, "Manage usage alerts", and Alerts takes either. The reads
// are retried, the writes sent once. A TOO_SOON refusal is a KindRateLimited
// *Error whose RetryAfter says when, and no call waits it out.
type UsageAPI struct {
	api     *api.ClientWithResponses
	retries int
}

// UsageOptions narrows Series. A zero field is left out: without Since and
// Until the API covers the last 30 days.
type UsageOptions struct {
	Since time.Time
	Until time.Time
	// By splits the figures by status or key. Empty gives the exact ones your
	// quota counts.
	By string
}

// UsageTopOptions is the span Top ranks over. A zero field is left out.
type UsageTopOptions struct {
	Since time.Time
	Until time.Time
}

// UsageAlertRequest is what CreateAlert and UpdateAlert send. A zero field is
// left out.
type UsageAlertRequest struct {
	Name string
	// ClearName sends an empty name, so that UpdateAlert drops the one the alert
	// has and it goes by its share again. Setting it and Name is a bad_request.
	ClearName bool
	// ThresholdPct is the share of the quota that sends the alert, which can go
	// past 100. CreateAlert needs it.
	ThresholdPct int
}

// The usage shapes, re-exported so a consumer never has to name an internal
// package.
type (
	Usage           = api.Usage
	UsageSeries     = api.UsageSeries
	UsagePoint      = api.UsagePoint
	UsageRanking    = api.UsageRanking
	UsageRankingRow = api.UsageRankingRow
	UsageAlert      = api.UsageAlert
	UsageAlertList  = api.UsageAlertList
)

// Series is your requests over time, by the hour, or by the day past 14 days.
func (u *UsageAPI) Series(ctx context.Context, opts UsageOptions) (*Usage, error) {
	params := &api.UsageSeriesParams{Since: instant(opts.Since), Until: instant(opts.Until)}
	if opts.By != "" {
		by := api.UsageSeriesParamsBy(opts.By)
		params.By = &by
	}
	return withRetry(ctx, u.retries, func() (*Usage, error) {
		return decodeAnswer[Usage](u.api.UsageSeries(ctx, params))
	})
}

// Top is what your requests have most in common, largest first: by is status,
// key, client_ip, user_agent, dataset, kind, country, asn or company_type.
// Total is nil where the ranking has none.
func (u *UsageAPI) Top(ctx context.Context, by string, opts UsageTopOptions) (*UsageRanking, error) {
	params := &api.UsageTopParams{
		Since: instant(opts.Since), Until: instant(opts.Until), By: api.UsageTopParamsBy(by),
	}
	return withRetry(ctx, u.retries, func() (*UsageRanking, error) {
		return decodeAnswer[UsageRanking](u.api.UsageTop(ctx, params))
	})
}

// Alerts is your organization's usage alerts, and how many it may have.
func (u *UsageAPI) Alerts(ctx context.Context) (*UsageAlertList, error) {
	return withRetry(ctx, u.retries, func() (*UsageAlertList, error) {
		return decodeAnswer[UsageAlertList](u.api.UsageListAlerts(ctx))
	})
}

// CreateAlert adds an alert.
func (u *UsageAPI) CreateAlert(ctx context.Context, r UsageAlertRequest) (*UsageAlert, error) {
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return alertOf(decodeAnswer[api.UsageAlertResult](
		u.api.UsageCreateAlertWithBody(ctx, jsonContentType, body)))
}

// UpdateAlert changes what r sets. An alert's ID is a UUID, as Alerts returns
// it, and other text is a bad_request *Error.
func (u *UsageAPI) UpdateAlert(ctx context.Context, id string, r UsageAlertRequest) (*UsageAlert, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return alertOf(decodeAnswer[api.UsageAlertResult](
		u.api.UsageUpdateAlertWithBody(ctx, id, jsonContentType, body)))
}

// DeleteAlert removes an alert.
func (u *UsageAPI) DeleteAlert(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	_, err := decodeAnswer[api.AccountRc](u.api.UsageDeleteAlert(ctx, id))
	return err
}

func (r UsageAlertRequest) body() (io.Reader, error) {
	if r.Name != "" && r.ClearName {
		return nil, &Error{Kind: KindBadRequest, Message: "set Name or ClearName, not both"}
	}
	m := members{}
	m.put("name", r.Name, r.Name != "" || r.ClearName)
	m.put("threshold_pct", r.ThresholdPct, r.ThresholdPct != 0)
	return m.body()
}

func alertOf(answer *api.UsageAlertResult, err error) (*UsageAlert, error) {
	if err != nil {
		return nil, err
	}
	return &answer.Alert, nil
}

func instant(when time.Time) *time.Time {
	if when.IsZero() {
		return nil
	}
	return &when
}
