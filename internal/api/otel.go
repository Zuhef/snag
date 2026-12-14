package api

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// OTelView is the body of GET /v1/otel. Config is nil when no otel block
// is configured.
type OTelView struct {
	Config *rules.OTelConfig `json:"config"`
	Status events.OTelStats  `json:"status"`
}

// OTelStateView is the otel member of GET /v1/state.
type OTelStateView struct {
	State string `json:"state"`
}

func (s *Server) handleOTel(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, OTelView{Config: s.eng.Config().OTel, Status: s.eng.OTelStats()})
}

// handleOTelTest serves POST /v1/otel/test: one synthetic span sent to
// the committed endpoint. The request names nothing; a body is read
// (bounded) and ignored, like the other verbs. It changes no state, so it
// records no event.
func (s *Server) handleOTelTest(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	if _, err := readBody(w, r); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	res, err := s.eng.TestOTel(r.Context())
	switch {
	case errors.Is(err, otel.ErrNoBlock):
		writeError(w, http.StatusConflict, "otel", "no otel block is configured")
	case errors.Is(err, otel.ErrTestBusy):
		writeError(w, http.StatusTooManyRequests, "", "another export test is running")
	case err != nil:
		s.writeErr(w, r, err, "")
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

// otelStats returns the exporter's status, or nil without an otel block.
func (s *Server) otelStats() *events.OTelStats {
	if s.eng.RuleSet().Trace() == nil {
		return nil
	}
	st := s.eng.OTelStats()
	return &st
}

// otelDropReasons are the reasons of snag_otel_spans_dropped_total, in
// the order they are written.
var otelDropReasons = []string{events.OTelDropQueueFull, events.OTelDropExportFailed, events.OTelDropTooLarge,
	events.OTelDropRefused, events.OTelDropShutdown}

// writeOTelMetrics appends the exporter's series. They are always
// present: zero until a block has been set; removing the block or
// POST /v1/reset does not reset them.
func writeOTelMetrics(b *bytes.Buffer, st events.OTelStats) {
	one := func(metric, typ, help string, v uint64) {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", metric, help, metric, typ, metric, v)
	}
	one("snag_otel_spans_queued_total", "counter", "Spans queued for trace export.", st.Queued)
	one("snag_otel_spans_exported_total", "counter", "Spans the trace collector accepted.", st.Exported)
	one("snag_otel_spans_rejected_total", "counter", "Spans the trace collector rejected in a partial success.", st.Rejected)
	fmt.Fprintf(b, "# HELP snag_otel_spans_dropped_total Spans lost before export, by reason.\n# TYPE snag_otel_spans_dropped_total counter\n")
	for _, r := range otelDropReasons {
		fmt.Fprintf(b, "snag_otel_spans_dropped_total{reason=%q} %d\n", r, st.Dropped[r])
	}
	fmt.Fprintf(b, "# HELP snag_otel_exports_total Export requests, by result.\n# TYPE snag_otel_exports_total counter\n")
	fmt.Fprintf(b, "snag_otel_exports_total{result=\"ok\"} %d\nsnag_otel_exports_total{result=\"error\"} %d\n", st.Exports, st.ExportErrors)
	fmt.Fprintf(b, "# HELP snag_otel_queue_spans Spans waiting for export, the batch in flight included.\n# TYPE snag_otel_queue_spans gauge\nsnag_otel_queue_spans %d\n", st.QueueSpans)
}
