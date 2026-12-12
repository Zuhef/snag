package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// Minimum terminal size for the full layout.
const (
	minWidth  = 60
	minHeight = 16
)

// View renders the UI.
func (m *model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "snag"
	return v
}

// layout holds the computed heights of the screen regions.
type layout struct {
	panicLine bool
	mainH     int
	logH      int
	leftW     int
	rightW    int
}

func (m *model) layout() layout {
	l := layout{panicLine: m.panic}
	fixed := 1 + 1 + 1 + 1 + 2 // header, separator, stats, log title, footer
	if l.panicLine {
		fixed++
	}
	rest := max(m.height-fixed, 0)
	l.mainH = max(rest*55/100, min(rest, 4))
	l.logH = max(rest-l.mainH, 0)
	l.leftW = min(max(m.width*3/10, 24), 36)
	l.rightW = max(m.width-l.leftW-1, 0)
	return l
}

// logHeight is the number of log lines shown.
func (m *model) logHeight() int { return m.layout().logH }

// render builds the whole screen as exactly height lines of exactly
// width cells (fewer when the terminal is smaller than minWidth or
// minHeight, which shows a notice instead).
func (m *model) render() string {
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return ""
	}
	if w < minWidth || h < minHeight {
		return m.renderTooSmall()
	}
	l := m.layout()
	lines := make([]string, 0, h)
	lines = append(lines, m.renderHeader())
	if l.panicLine {
		text := "!! PANIC MODE ON — every rule is bypassed. Press P to resume fault injection !!"
		if m.panicUntil != nil {
			text = "!! PANIC MODE ON — every rule is bypassed; faults return in " + m.countdown(*m.panicUntil) + " (P resumes now) !!"
		}
		lines = append(lines, m.st.panic.Render(fit(text, w)))
	}
	if box := m.overlayLines(); box != nil {
		lines = append(lines, m.renderOverlay(box, m.overlayHeight())...)
	} else {
		left := m.renderProxies(l.leftW, l.mainH)
		right := m.renderRules(l.rightW, l.mainH)
		sep := m.st.dim.Render("│")
		for i := range l.mainH {
			lines = append(lines, left[i]+sep+right[i])
		}
		lines = append(lines, m.st.dim.Render(strings.Repeat("─", l.leftW)+"┴"+strings.Repeat("─", l.rightW)))
		lines = append(lines, m.renderStats(w))
		lines = append(lines, m.renderLogTitle(w))
		lines = append(lines, m.renderLog(w, l.logH)...)
	}
	lines = append(lines, m.renderFooter(w)...)
	for len(lines) < h {
		lines = append(lines, strings.Repeat(" ", w))
	}
	return strings.Join(lines[:h], "\n")
}

func (m *model) renderTooSmall() string {
	msg := []string{
		"snag: terminal too small",
		fmt.Sprintf("need at least %d×%d, have %d×%d", minWidth, minHeight, m.width, m.height),
		"enlarge the window, or press q to quit",
	}
	if m.panic {
		msg = append([]string{"PANIC MODE ON"}, msg...)
	}
	out := make([]string, 0, m.height)
	for i := 0; i < len(msg) && i < m.height; i++ {
		out = append(out, fit(msg[i], m.width))
	}
	return strings.Join(out, "\n")
}

// --- header ---------------------------------------------------------------

func (m *model) connText() string {
	switch m.conn.phase {
	case connLive:
		return "● live"
	case connDown:
		s := "✗ disconnected — retrying"
		if d := m.conn.retryAt.Sub(m.now()); d > 0 {
			s += " in " + d.Round(time.Second).String()
		}
		if m.conn.err != "" {
			s += " (" + m.conn.err + ")"
		}
		return s
	}
	return "○ connecting…"
}

func (m *model) renderHeader() string {
	panic := "panic off"
	switch {
	case m.panic && m.panicUntil != nil:
		panic = "PANIC (auto-off " + m.countdown(*m.panicUntil) + ")"
	case m.panic:
		panic = "PANIC ON"
	}
	n := len(m.proxies)
	noun := "proxies"
	if n == 1 {
		noun = "proxy"
	}
	left := fmt.Sprintf(" snag ─ %d %s ─ seed %d ─ v%d ", n, noun, m.seed, m.version)
	if !m.have {
		left = " snag ─ loading… "
	}
	right := " " + panic + " │ ? help "
	conn := " " + m.connText() + " │"
	// Keep the connection state visible; shrink it before the rest.
	room := m.width - width(left) - width(right)
	conn = trunc(clean(conn), max(room, 0))
	line := fit(left, m.width-width(right)-width(conn)) + conn + right
	return m.st.header.Render(fit(line, m.width))
}

// --- proxies pane ---------------------------------------------------------

func (m *model) proxyConns(p *client.ProxyView) int64 {
	if m.stats != nil {
		if ps, ok := m.stats.Proxies[p.Name]; ok {
			return ps.ConnsActive
		}
	}
	return p.Status.ActiveConns
}

func proxyState(p *client.ProxyView) string {
	switch {
	case p.Status.Error != "":
		return "ERR"
	case !p.Enabled:
		return "off"
	case p.Status.Listening:
		return "up"
	}
	return "down"
}

func (m *model) renderProxies(w, h int) []string {
	out := make([]string, 0, h)
	title := m.st.title
	if m.focus == paneProxies {
		title = m.st.focusTitle
	}
	out = append(out, title.Render(fit("PROXIES", w)))
	switch {
	case !m.have:
		out = append(out, m.st.dim.Render(fit(" loading…", w)))
	case len(m.proxies) == 0:
		out = append(out, m.st.dim.Render(fit(" no proxies", w)), m.st.dim.Render(fit(" add one: snag proxy add", w)))
	default:
		detail := m.proxyDetail(w)
		listH := max(h-1-len(detail), 1)
		start := scrollStart(m.proxyIdx, len(m.proxies), listH)
		for i := start; i < len(m.proxies) && len(out) < 1+listH; i++ {
			p := &m.proxies[i]
			marker := "  "
			if i == m.proxyIdx {
				marker = "▸ "
			}
			st := proxyState(p)
			right := fmt.Sprintf(" %-5s %-4s%3s", clean(string(p.Protocol)), st, compactInt(m.proxyConns(p)))
			nameW := max(w-width(marker)-width(right), 1)
			line := marker + fit(p.Name, nameW) + right
			line = fit(line, w)
			switch {
			case i == m.proxyIdx && m.focus == paneProxies:
				line = m.st.selected.Render(line)
			case i == m.proxyIdx:
				line = m.st.title.Render(line)
			case st == "ERR":
				line = m.st.bad.Render(line)
			case st != "up":
				line = m.st.dim.Render(line)
			}
			out = append(out, line)
		}
		for len(out) < h-len(detail) {
			out = append(out, strings.Repeat(" ", w))
		}
		out = append(out, detail...)
	}
	for len(out) < h {
		out = append(out, strings.Repeat(" ", w))
	}
	return out[:h]
}

// proxyDetail describes the selected proxy in two lines.
func (m *model) proxyDetail(w int) []string {
	p := m.selectedProxy()
	if p == nil {
		return nil
	}
	addr := p.Status.Addr
	if addr == "" {
		addr = p.Listen
	}
	l1 := m.st.dim.Render(fit(" "+addr+" → "+p.Upstream, w))
	var l2 string
	if p.Status.Error != "" {
		l2 = m.st.bad.Render(fit(" error: "+p.Status.Error, w))
	} else {
		l2 = m.st.dim.Render(fit(fmt.Sprintf(" %s, %d conns", proxyState(p), m.proxyConns(p)), w))
	}
	return []string{l1, l2}
}

// compactInt formats n in at most 4 characters.
func compactInt(n int64) string {
	switch {
	case n < 0:
		return "0"
	case n < 1000:
		return strconv.FormatInt(n, 10)
	case n < 1_000_000:
		return strconv.FormatInt(n/1000, 10) + "k"
	}
	return strconv.FormatInt(n/1_000_000, 10) + "M"
}

// scrollStart returns the first index to show so that sel is visible in
// a window of h rows over n items.
func scrollStart(sel, n, h int) int {
	if h <= 0 || n <= h {
		return 0
	}
	start := sel - h/2
	return min(max(start, 0), n-h)
}

// --- rules pane -----------------------------------------------------------

func (m *model) renderRules(w, h int) []string {
	out := make([]string, 0, h)
	title := m.st.title
	if m.focus == paneRules {
		title = m.st.focusTitle
	}
	name := "all"
	if p := m.selectedProxy(); p != nil {
		name = p.Name
	}
	out = append(out, title.Render(fit("RULES ("+clean(name)+")", w)))
	if p := m.selectedProxy(); p != nil && p.Status.Error != "" && h > 3 {
		out = append(out, m.st.bad.Render(fit(" proxy not listening — error: "+p.Status.Error, w)))
	}
	vis := m.visibleRules()
	switch {
	case !m.have:
		out = append(out, m.st.dim.Render(fit(" loading…", w)))
	case len(vis) == 0:
		out = append(out, m.st.dim.Render(fit(" no rules here — press n to add one from a preset", w)))
	default:
		listH := h - len(out)
		// Each rule is one row; the selected one has a slider row too.
		rows := len(vis) + 1
		selRow := m.ruleIdx
		start := scrollStart(selRow, rows, listH)
		if selRow+1 >= start+listH && selRow+1 < rows {
			start = min(selRow+2-listH, rows-listH)
		}
		start = max(start, 0)
		row := 0
		for j, i := range vis {
			r := &m.rules[i]
			if row >= start && len(out) < h {
				out = append(out, m.ruleLine(r, j == m.ruleIdx, w))
			}
			row++
			if j == m.ruleIdx {
				if row >= start && len(out) < h {
					out = append(out, m.sliderLine(r, w))
				}
				row++
			}
		}
	}
	for len(out) < h {
		out = append(out, strings.Repeat(" ", w))
	}
	return out[:h]
}

func (m *model) ruleLine(r *client.Rule, selected bool, w int) string {
	box := "[ ]"
	if r.Enabled {
		box = "[x]"
	}
	name := r.Name
	if r.Proxy == "*" {
		name += " (*)"
	}
	// An expiring rule ends with its countdown, which is kept visible.
	exp := ""
	if r.ExpiresAt != nil {
		exp = " exp " + m.countdown(r.ExpiresAt.Time())
	}
	nameW := min(max(w*35/100, 12), 32)
	trigW := 12
	actW := max(w-1-3-1-nameW-1-trigW-1-width(exp), 0)
	line := " " + box + " " + fit(name, nameW) + " " + fit(triggerSummary(r.Trigger), trigW) + " " + fit(actionsSummary(r.Actions), actW) + exp
	line = fit(line, w)
	switch {
	case selected && m.focus == paneRules:
		return m.st.selected.Render(line)
	case selected:
		return m.st.title.Render(line)
	case !r.Enabled:
		return m.st.dim.Render(line)
	}
	return line
}

// pendText describes the progress of the rule's slider edit.
func (m *model) pendText(name string) string {
	p := m.pend[name]
	if p == nil {
		return ""
	}
	switch p.state {
	case pendWaiting:
		return "● pending"
	case pendApplying:
		return "… applying"
	case pendApplied:
		return "✓ applied"
	case pendFailed:
		return "✗ " + p.err
	}
	return ""
}

func (m *model) sliderLine(r *client.Rule, w int) string {
	ks := knobsFor(r)
	if len(ks) == 0 {
		return m.st.dim.Render(fit("     no adjustable value — e edits the rule as YAML", w))
	}
	i := clampIdx(m.knobIdx, len(ks))
	k := ks[i]
	v := k.value(r)
	label := "     " + k.label + " "
	val := " " + k.format(v)
	idx := ""
	if len(ks) > 1 {
		idx = fmt.Sprintf(" [%d/%d tab]", i+1, len(ks))
	}
	pend := m.pendText(r.Name)
	if pend != "" {
		pend = "  " + pend
	}
	trackW := w - width(label) - width(val) - width(idx) - width(clean(pend)) - 2
	if trackW < 8 {
		pend = ""
		trackW = w - width(label) - width(val) - width(idx) - 2
	}
	if trackW < 8 {
		idx = ""
		trackW = w - width(label) - width(val) - 2
	}
	trackW = min(trackW, 40)
	if trackW < 3 {
		return fit(label+val, w)
	}
	pos := int(k.fraction(v)*float64(trackW-1) + 0.5)
	track := "├" + strings.Repeat("─", pos) + "●" + strings.Repeat("─", trackW-1-pos) + "┤"
	text := trunc(clean(label), w)
	rest := w - width(text)
	trackR := m.st.sliderOn.Render(trunc(track, rest))
	rest -= min(width(track), rest)
	tail := trunc(clean(val+idx+pend), max(rest, 0))
	rest -= width(tail)
	style := m.st.dim
	if p := m.pend[r.Name]; p != nil && p.state == pendFailed {
		style = m.st.bad
	}
	return text + trackR + style.Render(tail) + strings.Repeat(" ", max(rest, 0))
}

// --- stats bar ------------------------------------------------------------

// windowHist returns the latency histogram of proxy name ("" sums all
// proxies) over the stats window, falling back to the lifetime histogram
// when the window cannot be computed (counters were reset).
func (m *model) windowHist(name string) hist {
	if len(m.hists) == 0 {
		return hist{}
	}
	pick := func(snap map[string]hist) hist {
		if name != "" {
			return snap[name]
		}
		var sum hist
		for _, h := range snap {
			sum.add(h)
		}
		return sum
	}
	cur := pick(m.hists[len(m.hists)-1])
	if len(m.hists) < 2 {
		return cur
	}
	if d, ok := cur.sub(pick(m.hists[0])); ok {
		return d
	}
	return cur
}

func (m *model) renderStats(w int) string {
	name := ""
	label := "all proxies"
	if p := m.selectedProxy(); p != nil {
		name, label = p.Name, p.Name
	}
	// A long name must leave room for the numbers.
	label = short(label, max(min(24, w/4), 1))
	if m.stats == nil {
		return m.st.dim.Render(fit(" "+label+": waiting for statistics…", w))
	}
	var ps client.ProxyStats
	if name != "" {
		ps = m.stats.Proxies[name]
	} else {
		for _, p := range m.stats.Proxies {
			ps.Requests += p.Requests
			ps.Faults += p.Faults
			ps.ConnFaults += p.ConnFaults
			ps.Errors += p.Errors
			ps.ConnsActive += p.ConnsActive
			ps.Rates.Requests += p.Rates.Requests
			ps.Rates.Errors += p.Rates.Errors
		}
	}
	text := trunc(clean(m.statsText(label, name, ps)), w)
	rest := w - width(text)
	spark := ""
	if s := m.spark[name]; s != nil && rest >= 10 {
		sw := min(rest-6, sparkWindow)
		spark = sparkline(s.last(sw), sw) + " (60s)"
	}
	line := text + m.st.ok.Render(spark)
	return line + strings.Repeat(" ", max(w-width(text)-width(spark), 0))
}

// statsText is the text of the stats bar for proxy name ("" is all
// proxies), labelled label.
func (m *model) statsText(label, name string, ps client.ProxyStats) string {
	h := m.windowHist(name)
	q := func(x float64) string {
		v, inf, ok := h.quantile(x)
		switch {
		case !ok:
			return "–"
		case inf:
			return ">" + fmtMS(v)
		}
		return fmtMS(v)
	}
	inj := "–"
	if ps.Requests > 0 {
		f := float64(ps.Faults-min(ps.ConnFaults, ps.Faults)) / float64(ps.Requests) * 100
		inj = fmtFixed(min(f, 100), 1) + "%"
	}
	// Connection-level faults (all a plain tcp proxy has, as it sees no
	// requests) are not part of the injected share: count them apart.
	if ps.ConnFaults > 0 {
		inj += "  conn faults " + strconv.FormatUint(ps.ConnFaults, 10)
	}
	return fmt.Sprintf(" %s  req/s %s  p50 %s  p99 %s  injected %s  errors %d (%s/s)  conns %d ",
		label, fmtFixed(ps.Rates.Requests, 1), q(0.5), q(0.99), inj, ps.Errors, fmtFixed(ps.Rates.Errors, 1), ps.ConnsActive)
}

// --- log pane -------------------------------------------------------------

// filteredLog returns the logged events passing the current filter,
// oldest first.
func (m *model) filteredLog() []*client.Event {
	out := make([]*client.Event, 0, m.log.len())
	for i := range m.log.len() {
		if e := m.log.at(i); matchFilter(e, m.logFilter) {
			out = append(out, e)
		}
	}
	return out
}

func (m *model) renderLogTitle(w int) string {
	parts := []string{" LOG"}
	if f := formatFilter(m.logFilter); f != "" {
		parts = append(parts, "filter: "+f)
	} else {
		parts = append(parts, "all events")
	}
	if m.dropped > 0 {
		parts = append(parts, fmt.Sprintf("%d dropped", m.dropped))
	}
	if m.logScroll > 0 {
		parts = append(parts, fmt.Sprintf("scrolled back %d — f follows", m.logScroll))
	}
	parts = append(parts, "/ filter · PgUp/PgDn scroll")
	return m.st.title.Render(fit(strings.Join(parts, "  "), w))
}

func (m *model) renderLog(w, h int) []string {
	out := make([]string, 0, h)
	evs := m.filteredLog()
	if len(evs) == 0 && h > 0 {
		msg := " no events yet"
		if m.logFilter != (client.Filter{}) {
			msg = " no events match the filter"
		}
		out = append(out, m.st.dim.Render(fit(msg, w)))
	}
	end := len(evs) - min(m.logScroll, max(len(evs)-1, 0))
	start := max(end-h, 0)
	for _, e := range evs[start:end] {
		out = append(out, m.kindStyle(e.Kind).Render(fit(eventLine(e), w)))
	}
	for len(out) < h {
		out = append(out, strings.Repeat(" ", w))
	}
	return out[:h]
}

func (m *model) kindStyle(kind string) styleRenderer {
	switch kind {
	case client.KindFault:
		return m.st.kindFault
	case client.KindPass:
		return m.st.kindPass
	case client.KindError:
		return m.st.kindError
	case client.KindConnOpen, client.KindConnClose:
		return m.st.kindConn
	case client.KindConfig:
		return m.st.kindConfig
	}
	return m.st.dim
}

// styleRenderer is the part of lipgloss.Style the view uses.
type styleRenderer interface {
	Render(...string) string
}

// kindLabel is the fixed-width text tag of an event kind, so the kind is
// readable without colour.
func kindLabel(kind string) string {
	switch kind {
	case client.KindFault:
		return "FAULT"
	case client.KindPass:
		return "pass "
	case client.KindError:
		return "ERROR"
	case client.KindConnOpen:
		return "open "
	case client.KindConnClose:
		return "close"
	case client.KindConfig:
		return "cfg  "
	}
	return trunc(clean(kind), 5)
}

// eventLine formats one event. Every field is untrusted; the caller
// cleans and truncates the whole line (fit), and the pieces are cleaned
// here too so that separators stay intact.
func eventLine(e *client.Event) string {
	var b strings.Builder
	if !e.Time.IsZero() {
		b.WriteString(e.Time.Local().Format("15:04:05") + " ")
	}
	b.WriteString(kindLabel(e.Kind) + " ")
	b.WriteString(clean(e.Proxy))
	if e.ReqID != 0 {
		fmt.Fprintf(&b, " #%d", e.ReqID)
	} else if e.ConnID != 0 {
		fmt.Fprintf(&b, " c%d", e.ConnID)
	}
	if e.Method != "" || e.Path != "" {
		b.WriteString(" " + clean(e.Method) + " " + clean(e.Path))
	}
	if len(e.Applied) > 0 {
		parts := make([]string, 0, len(e.Applied))
		for _, a := range e.Applied {
			parts = append(parts, clean(a.Rule)+":"+clean(a.Action))
		}
		if e.AppliedOmitted > 0 {
			parts = append(parts, fmt.Sprintf("+%d more", e.AppliedOmitted))
		}
		b.WriteString("  " + strings.Join(parts, ","))
	} else if e.Rule != "" {
		b.WriteString("  " + clean(e.Rule))
		if e.Action != "" {
			b.WriteString(":" + clean(e.Action))
		}
	}
	if e.Status != 0 {
		fmt.Fprintf(&b, "  → %d", e.Status)
	}
	if e.SQLState != "" {
		b.WriteString("  sqlstate " + clean(e.SQLState))
	}
	if e.DurMS > 0 {
		b.WriteString("  " + fmtMS(e.DurMS))
	}
	if e.Bytes > 0 {
		fmt.Fprintf(&b, "  %dB", e.Bytes)
	}
	if ra := e.RetryAfter; ra != nil {
		switch {
		case ra.Violation:
			fmt.Fprintf(&b, "  early retry %s (armed by #%d)", fmtMS(float64(ra.EarlyMS)), ra.ArmedReqID)
			if ra.Refaulted {
				b.WriteString(", refaulted")
			}
		case ra.Honored:
			b.WriteString("  retry ok after " + fmtMS(float64(ra.WaitedMS)))
		}
		if ra.ArmedMS > 0 {
			b.WriteString("  retry-after " + fmtMS(float64(ra.ArmedMS)))
		}
	}
	if s := e.SSE; s != nil {
		b.WriteString("  " + sseLine(s))
	}
	if r := e.Redis; r != nil && *r != (client.RedisInfo{}) {
		b.WriteString("  " + redisLine(r))
	}
	if q := e.MySQL; q != nil && *q != (client.MySQLInfo{}) {
		b.WriteString("  " + mysqlLine(q))
	}
	if e.Detail != "" {
		b.WriteString("  " + clean(e.Detail))
	}
	return b.String()
}

// sseLine describes what the event-stream stage did: events in and out,
// then only the counts and outcomes that are set.
func sseLine(s *client.SSEInfo) string {
	parts := []string{fmt.Sprintf("sse %d→%d events", s.EventsIn, s.EventsOut)}
	if s.Dropped > 0 {
		parts = append(parts, fmt.Sprintf("%d dropped", s.Dropped))
	}
	if s.Duplicated > 0 {
		parts = append(parts, fmt.Sprintf("%d duplicated", s.Duplicated))
	}
	if s.Stripped > 0 {
		parts = append(parts, fmt.Sprintf("%d stripped", s.Stripped))
	}
	if s.DelayedMS > 0 {
		parts = append(parts, "delayed "+fmtMS(s.DelayedMS))
	}
	if s.ErrorInjected != "" {
		parts = append(parts, "error "+clean(s.ErrorInjected))
	}
	if s.Cut != "" {
		parts = append(parts, "cut by "+clean(s.Cut)+" ("+clean(s.End)+")")
	}
	if s.Passthrough != "" {
		parts = append(parts, "passed through: "+clean(s.Passthrough))
	}
	return strings.Join(parts, ", ")
}

// redisLine lists the set fields of a Redis command's event, the key last.
func redisLine(r *client.RedisInfo) string {
	var parts []string
	if r.Keys > 0 {
		parts = append(parts, fmt.Sprintf("keys %d", r.Keys))
	}
	for _, f := range [][2]string{{"error", r.Error}, {"reply", r.Reply}, {"passthrough", r.Passthrough}, {"key", r.Key}} {
		if f[1] != "" {
			parts = append(parts, f[0]+" "+events.EscapeToken(f[1]))
		}
	}
	return "redis " + strings.Join(parts, ", ")
}

// mysqlLine lists the set fields of a MySQL statement's event, the command
// first.
func mysqlLine(q *client.MySQLInfo) string {
	var parts []string
	if q.Command != "" {
		parts = append(parts, events.EscapeToken(q.Command))
	}
	if q.Errno != 0 {
		parts = append(parts, fmt.Sprintf("errno %d", q.Errno))
	}
	if q.Rollback {
		parts = append(parts, "rollback")
	}
	if q.Skipped != "" {
		parts = append(parts, "skipped "+events.EscapeToken(q.Skipped))
	}
	return "mysql " + strings.Join(parts, ", ")
}

// --- footer ---------------------------------------------------------------

func (m *model) renderFooter(w int) []string {
	var first string
	switch m.mode {
	case modeFilter, modeExport, modeRuleName, modeRuleTTL, modePanicTTL:
		first = m.input.view(w, func(s string) string { return m.st.selected.Render(s) })
		if m.inputErr != "" {
			first = m.st.bad.Render(fit("✗ "+m.inputErr+"  (esc cancels)", w))
		}
		second := "enter confirm · esc cancel"
		if m.inputErr != "" {
			second = "keep typing to fix · enter confirm · esc cancel"
		}
		return []string{first, m.st.dim.Render(fit(second, w))}
	case modeConfirm:
		q := "Reset: disable every rule and clear all counters? (y/n)"
		if m.confirm == confirmDelete {
			q = "Delete rule " + m.confirmTarget + "? (y/n)"
		}
		return []string{m.st.warn.Render(fit(q, w)), m.st.dim.Render(fit("y confirm · n or esc cancel", w))}
	}
	switch {
	case m.status != "" && m.statusErr:
		first = m.st.bad.Render(fit(m.statusAt.Format("15:04:05")+" ✗ "+m.status, w))
	case m.status != "":
		first = m.st.ok.Render(fit(m.statusAt.Format("15:04:05")+" "+m.status, w))
	default:
		first = strings.Repeat(" ", w)
	}
	return []string{first, m.st.dim.Render(fit(defaultKeys.hints(), w))}
}

// --- overlays -------------------------------------------------------------

// overlay is a titled box drawn over the body.
type overlay struct {
	title string
	lines []string
	// sel is the highlighted line, or -1.
	sel    int
	footer string
}

func (m *model) overlayLines() *overlay {
	switch m.mode {
	case modeHelp:
		return &overlay{title: "Keys", sel: -1, lines: defaultKeys.helpText(), footer: "esc or ? closes"}
	case modePresetPick:
		lines := make([]string, len(m.presets))
		for i := range m.presets {
			p := &m.presets[i]
			lines[i] = fmt.Sprintf("%-7s %-26s %s", p.kind, clean(p.name), clean(p.desc))
		}
		return &overlay{title: "New rule — pick a preset", lines: lines, sel: m.pickIdx, footer: "↑↓ select · enter choose · esc cancel"}
	case modeProxyPick:
		lines := make([]string, len(m.proxyChoices))
		for i, n := range m.proxyChoices {
			lines[i] = n
			if n == "*" {
				lines[i] = "* (every proxy)"
			}
		}
		title := "Target proxy"
		if m.pickPreset != nil {
			title = "Target proxy for " + m.pickPreset.name
		}
		return &overlay{title: title, lines: lines, sel: m.pickIdx, footer: "↑↓ select · enter choose · esc back"}
	case modeEditErrors:
		lines := []string{"The rule was not saved. Problems:"}
		lines = append(lines, m.editErrs...)
		return &overlay{title: "Rule " + m.editRule + " was not saved", lines: lines, sel: -1, footer: "e edit again · esc discard the edit"}
	}
	return nil
}

// overlayHeight is the number of lines an overlay covers (everything
// between the header and the footer).
func (m *model) overlayHeight() int {
	l := m.layout()
	return l.mainH + 1 + 1 + 1 + l.logH
}

// overlayBody returns the lines of o as drawn in an overlay h lines high
// (long text lines wrapped) and how many of them fit at once.
func (m *model) overlayBody(o *overlay, h int) (body []string, maxBody int) {
	inner := min(m.width-2, 90) - 4
	for _, l := range o.lines {
		cl := clean(l)
		if o.sel >= 0 || inner < 1 {
			body = append(body, cl)
			continue
		}
		// Wrap long lines (error messages) instead of cutting them.
		wrapped := ansi.HardwrapWc(cl, inner, true)
		body = append(body, strings.Split(wrapped, "\n")...)
	}
	return body, max(h-4, 1)
}

// renderOverlay draws o as a centered box in h lines of the full width.
// A list overlay (sel >= 0) keeps its selection visible; a text overlay
// shows its lines from m.overlayScroll.
func (m *model) renderOverlay(o *overlay, h int) []string {
	w := m.width
	boxW := min(w-2, 90)
	inner := boxW - 4
	body, maxBody := m.overlayBody(o, h)
	start := min(max(m.overlayScroll, 0), max(len(body)-maxBody, 0))
	if o.sel >= 0 {
		start = scrollStart(o.sel, len(body), maxBody)
	}
	end := min(start+maxBody, len(body))
	boxH := end - start + 3
	top := max((h-boxH)/2, 0)
	left := max((w-boxW)/2, 0)
	blank := strings.Repeat(" ", w)
	out := make([]string, 0, h)
	for range top {
		out = append(out, blank)
	}
	row := func(s string) string {
		return strings.Repeat(" ", left) + s + strings.Repeat(" ", max(w-left-boxW, 0))
	}
	out = append(out, row(m.st.title.Render("┌"+borderText(o.title, boxW-2)+"┐")))
	for i := start; i < end; i++ {
		line := fit(body[i], inner)
		if i == o.sel {
			line = m.st.selected.Render(line)
		}
		out = append(out, row("│ "+line+" │"))
	}
	switch {
	case o.sel >= 0 && (end < len(body) || start > 0):
		out = append(out, row("│ "+fit(fmt.Sprintf("(%d of %d)", o.sel+1, len(body)), inner)+" │"))
	case o.sel < 0 && (end < len(body) || start > 0):
		out = append(out, row("│ "+fit(fmt.Sprintf("(lines %d-%d of %d: ↑↓ PgUp/PgDn scroll)", start+1, end, len(body)), inner)+" │"))
	default:
		out = append(out, row("│ "+strings.Repeat(" ", inner)+" │"))
	}
	out = append(out, row("└"+borderText(o.footer, boxW-2)+"┘"))
	for len(out) < h {
		out = append(out, blank)
	}
	return out[:h]
}

// borderText draws "─ text ───" exactly w cells wide.
func borderText(text string, w int) string {
	t := trunc(clean(" "+text+" "), max(w-1, 0))
	if w <= 0 {
		return ""
	}
	return "─" + t + strings.Repeat("─", max(w-1-width(t), 0))
}
