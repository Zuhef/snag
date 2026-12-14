package client

import (
	"context"
	"net/http"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// Trace export types. The otel block of the config turns export on; edit
// it with Config and PutConfig.
type (
	// OTelConfig is the otel block of the config.
	OTelConfig = rules.OTelConfig
	// OTelStats is the trace exporter's state and counters (also
	// Snapshot.OTel, nil without an otel block).
	OTelStats = events.OTelStats
)

// OTelView is the body of GET /v1/otel. Config is nil when no otel block
// is configured.
type OTelView struct {
	Config *OTelConfig `json:"config"`
	Status OTelStats   `json:"status"`
}

// OTelTestResult is the outcome of TestOTel. OK means the collector
// answered 2xx and rejected nothing. Error is the failure class only
// (as OTelStats.LastError), never text from the collector.
type OTelTestResult = events.OTelTestResult

// OTel returns the otel block and the exporter's status (GET /v1/otel).
func (c *Client) OTel(ctx context.Context) (*OTelView, error) {
	var out OTelView
	if err := c.doJSON(ctx, http.MethodGet, "/v1/otel", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TestOTel sends one synthetic span to the configured endpoint and
// reports how the collector answered (POST /v1/otel/test). The server
// answers 409 without an otel block and 429 while another test runs.
func (c *Client) TestOTel(ctx context.Context) (*OTelTestResult, error) {
	var out OTelTestResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/otel/test", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
