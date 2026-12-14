package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// logOptions holds the flags of snag log.
type logOptions struct {
	follow, asJSON    bool
	proxy, rule, kind string
	limit             int

	// scenario filters on a scenario: its config events and the
	// decisions of the rules it holds.
	scenario string

	// trace filters on a trace ID.
	trace string
}

// newLogCmd builds "snag log".
func newLogCmd(cf *clientFlags) *cobra.Command {
	o := &logOptions{}
	cmd := &cobra.Command{
		Use:   "log [--follow] [--json]",
		Short: "Print the decision log (recent events, or follow live)",
		Long: `Print recent events from snag's decision log, oldest first. With --follow,
keep printing new events until interrupted. --json prints one JSON object per
line. --limit N prints the N most recent events first (the server caps N at
the size of its event buffer); --limit 0 prints no backlog and only makes
sense with --follow.`,
		Args: noArgs,
		RunE: cf.runE(func(ctx context.Context, cmd *cobra.Command, c *client.Client, _ []string) error {
			if o.limit < 0 {
				return usageError(errors.New("--limit must not be negative"))
			}
			if o.limit == 0 && !o.follow {
				return usageError(errors.New("--limit 0 prints no backlog, so it needs --follow"))
			}
			if o.trace != "" && !events.ValidTraceID(o.trace) {
				return usageError(errors.New("--trace must be 32 lowercase hex characters"))
			}
			return runLog(ctx, cmd, c, o)
		}),
	}
	f := cmd.Flags()
	f.BoolVarP(&o.follow, "follow", "f", false, "keep printing new events")
	f.BoolVar(&o.asJSON, "json", false, "print one JSON object per line")
	f.StringVar(&o.proxy, "proxy", "", "only events of this proxy")
	f.StringVar(&o.rule, "rule", "", "only events of this rule")
	f.StringVar(&o.kind, "kind", "", "only events of this kind: fault, pass, conn_open, conn_close, error or config")
	f.StringVar(&o.scenario, "scenario", "", "only events of this scenario: its phase changes and the decisions of its rules")
	f.StringVar(&o.trace, "trace", "", "only events of this trace (`TRACE_ID`: 32 lowercase hex characters)")
	f.IntVar(&o.limit, "limit", 50, "number of recent events to print first; 0 prints no backlog (with --follow only)")
	addClientFlags(cmd, cf)
	return cmd
}

// runLog prints the backlog and, with --follow, the live stream. When
// following, the stream is opened first (it returns once the server has
// subscribed), then the backlog is read, so an event published in between
// is in both and printed once (by sequence number) instead of falling into
// a gap. With --proxy, --rule or --kind the server applies the filter
// shortly after it subscribed, so that guarantee holds for unfiltered
// streams.
func runLog(ctx context.Context, cmd *cobra.Command, c *client.Client, o *logOptions) error {
	out := cmd.OutOrStdout()
	filter := client.Filter{Proxy: o.proxy, Rule: o.rule, Kind: o.kind}
	filter.Scenario = o.scenario
	filter.TraceID = o.trace
	var s *client.Stream
	if o.follow {
		var err error
		if s, err = c.Events(ctx, filter); err != nil {
			return err
		}
		defer s.Close()
	}
	var last uint64
	if o.limit > 0 {
		evs, err := c.Log(ctx, client.LogQuery{Limit: o.limit, Proxy: o.proxy, Rule: o.rule, Kind: o.kind, Scenario: o.scenario, TraceID: o.trace})
		if err != nil {
			return err
		}
		for i := range evs {
			if err := printEvent(out, &evs[i], o.asJSON); err != nil {
				return err
			}
			last = max(last, evs[i].Seq)
		}
	}
	if !o.follow {
		return nil
	}
	for f := range s.Frames() {
		switch f.Type {
		case client.FrameEvent:
			if f.Event == nil || f.Event.Seq <= last {
				continue
			}
			last = f.Event.Seq
			if err := printEvent(out, f.Event, o.asJSON); err != nil {
				return err
			}
		case client.FrameDropped:
			fmt.Fprintf(cmd.ErrOrStderr(), "snag: %d event(s) dropped (output too slow)\n", f.N)
		}
	}
	if err := s.Err(); err != nil {
		if errors.Is(err, client.ErrServerClosed) {
			return errors.New("snag shut down; event stream closed")
		}
		return err
	}
	return nil
}

// printEvent prints one event as a text line or a JSON line.
func printEvent(w io.Writer, e *client.Event, asJSON bool) error {
	if asJSON {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = w.Write(append(escapeJSONControls(b), '\n'))
		return err
	}
	_, err := io.WriteString(w, formatEvent(e)+"\n")
	return err
}

// formatEvent renders an event as one human-readable line. Every value
// that comes from traffic is cleaned of terminal control characters.
func formatEvent(e *client.Event) string {
	var b strings.Builder
	b.WriteString(e.Time.Local().Format("15:04:05.000"))
	fmt.Fprintf(&b, " %-10s %s", e.Kind, e.Proxy)
	if e.ConnID != 0 {
		fmt.Fprintf(&b, " conn=%d", e.ConnID)
	}
	if e.ReqID != 0 {
		fmt.Fprintf(&b, " req=%d", e.ReqID)
	}
	if len(e.Applied) > 0 {
		parts := make([]string, len(e.Applied))
		for i, a := range e.Applied {
			parts[i] = a.Rule + "/" + a.Action
		}
		if e.AppliedOmitted > 0 {
			parts = append(parts, fmt.Sprintf("+%d more", e.AppliedOmitted))
		}
		b.WriteString(" [" + strings.Join(parts, " ") + "]")
	} else if e.Rule != "" || e.Action != "" {
		b.WriteString(" [" + e.Rule + "/" + e.Action + "]")
	}
	b.WriteString(scenarioToken(e))
	if e.Mock != "" {
		b.WriteString(" mock=" + e.Mock)
	} else if e.MockMiss {
		b.WriteString(" mock_miss")
	}
	if e.Method != "" || e.Path != "" {
		b.WriteString(" " + strings.TrimSpace(e.Method+" "+e.Path))
	}
	if e.Status != 0 {
		b.WriteString(" status=" + strconv.Itoa(e.Status))
	}
	if e.SQLState != "" {
		b.WriteString(" sqlstate=" + e.SQLState)
	}
	if e.DurMS != 0 {
		b.WriteString(" dur=" + strconv.FormatFloat(e.DurMS, 'f', 1, 64) + "ms")
	}
	if e.Bytes != 0 {
		b.WriteString(" bytes=" + strconv.FormatInt(e.Bytes, 10))
	}
	if ra := e.RetryAfter; ra != nil {
		switch {
		case ra.Violation:
			b.WriteString(" retry_after=early:" + events.FormatEarlyMS(ra.EarlyMS))
			if ra.Refaulted {
				b.WriteString(",refaulted")
			}
		case ra.Honored:
			b.WriteString(" retry_after=honored")
		}
		if ra.ArmedMS > 0 {
			b.WriteString(" retry_after=armed:" + strconv.FormatFloat(float64(ra.ArmedMS)/1000, 'f', -1, 64) + "s")
		}
	}
	if r := e.Redis; r != nil && *r != (client.RedisInfo{}) {
		b.WriteString(" redis=" + formatRedis(r))
	}
	if m := e.MySQL; m != nil && *m != (client.MySQLInfo{}) {
		b.WriteString(" mysql=" + formatMySQL(m))
	}
	if e.SSE != nil {
		b.WriteString(" sse=" + formatSSE(e.SSE))
	}
	if len(e.TraceID) >= 8 {
		b.WriteString(" trace=" + e.TraceID[:8])
	}
	if e.Detail != "" {
		b.WriteString(" " + e.Detail)
	}
	return clean(b.String())
}

// formatSSE renders an event's sse field as comma-separated key:value
// pairs; the event counts are always present, the rest only when set.
func formatSSE(s *client.SSEInfo) string {
	parts := []string{"in:" + strconv.FormatInt(s.EventsIn, 10), "out:" + strconv.FormatInt(s.EventsOut, 10)}
	for _, kv := range []struct {
		k string
		v int64
	}{{"dropped", s.Dropped}, {"duplicated", s.Duplicated}, {"stripped", s.Stripped}} {
		if kv.v != 0 {
			parts = append(parts, kv.k+":"+strconv.FormatInt(kv.v, 10))
		}
	}
	if s.DelayedMS > 0 {
		parts = append(parts, "delayed:"+strconv.FormatFloat(math.Round(s.DelayedMS*10)/10, 'f', -1, 64)+"ms")
	}
	for _, kv := range [][2]string{{"error", s.ErrorInjected}, {"cut", s.Cut}, {"end", s.End}, {"passthrough", s.Passthrough}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+":"+kv[1])
		}
	}
	return strings.Join(parts, ",")
}

// formatRedis renders an event's redis field as comma-separated key:value
// pairs, each only when set, the key last.
func formatRedis(r *client.RedisInfo) string {
	var parts []string
	if r.Keys != 0 {
		parts = append(parts, "keys:"+strconv.Itoa(r.Keys))
	}
	for _, kv := range [][2]string{{"error", r.Error}, {"reply", r.Reply}, {"passthrough", r.Passthrough}, {"key", r.Key}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+":"+events.EscapeToken(kv[1]))
		}
	}
	return strings.Join(parts, ",")
}

// formatMySQL renders an event's mysql field as comma-separated key:value
// pairs, each only when set.
func formatMySQL(m *client.MySQLInfo) string {
	var parts []string
	if m.Command != "" {
		parts = append(parts, "command:"+events.EscapeToken(m.Command))
	}
	if m.Errno != 0 {
		parts = append(parts, "errno:"+strconv.Itoa(m.Errno))
	}
	if m.Rollback {
		parts = append(parts, "rollback:true")
	}
	if m.Skipped != "" {
		parts = append(parts, "skipped:"+events.EscapeToken(m.Skipped))
	}
	return strings.Join(parts, ",")
}
