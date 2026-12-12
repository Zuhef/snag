package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

// UI sizing and pacing.
const (
	// logCapacity bounds the events kept for the log pane.
	logCapacity = 500
	// sparkWindow is the number of stats frames (about one per second)
	// kept for the req/s sparkline and the latency window.
	sparkWindow = 60
	// sliderDebounce coalesces slider presses into one PATCH.
	sliderDebounce = 150 * time.Millisecond
	// maxSeriesKeys bounds how many proxies keep a sparkline.
	maxSeriesKeys = 256
	// quitGrace bounds how long quitting waits for slider values that
	// were not sent yet to reach the server.
	quitGrace = 3 * time.Second
)

// quitTimeoutMsg ends the wait for unsent slider values on quit.
type quitTimeoutMsg struct{}

// pane is the focused list.
type pane int

const (
	paneProxies pane = iota
	paneRules
)

// mode is what the keyboard currently drives.
type mode int

const (
	modeNormal mode = iota
	modeHelp
	modeFilter
	modeConfirm
	modePresetPick
	modeProxyPick
	modeRuleName
	modeExport
	modeEditErrors
	// modeRuleTTL asks for the optional TTL of a rule added from a preset.
	modeRuleTTL
	// modePanicTTL asks how long timed panic mode lasts.
	modePanicTTL
)

// confirmKind is the action a y/n prompt guards.
type confirmKind int

const (
	confirmDelete confirmKind = iota
	confirmReset
)

// pendState is the progress of a slider edit.
type pendState int

const (
	pendIdle pendState = iota
	pendWaiting
	pendApplying
	pendApplied
	pendFailed
)

// pending tracks local, not yet acknowledged edits of one rule.
type pending struct {
	// gen counts slider moves; sent is the gen of the PATCH in flight.
	gen, sent uint64
	inflight  bool
	// queued is set when a debounce tick fired while a PATCH was in
	// flight: the newer values go out as soon as it returns.
	queued bool
	// actions and trigger name what changed since the last PATCH.
	actions, trigger bool
	state            pendState
	err              string
	toggling         bool
}

// overlays reports whether local values must win over a fetched state.
func (p *pending) overlays() bool {
	return p.inflight || p.queued || p.actions || p.trigger
}

// presetItem is one preset offered by the "new rule" picker.
type presetItem struct {
	kind    string // network, http, pg, redis or mysql
	name    string
	desc    string
	trigger client.Trigger
	// match is the match a new rule gets (redis presets suggest one).
	match   client.Match
	actions []client.Action
	// protocols the preset can target; nil means any.
	protocols []client.Protocol
}

// model is the whole TUI state. Update mutates it in place; commands
// never touch it (they only capture immutable values).
type model struct {
	ctx      context.Context
	c        *client.Client
	pump     *pump
	getenv   func(string) string
	now      func() time.Time
	schedule func(time.Duration, tea.Msg) tea.Cmd
	st       styles

	width, height int

	// Server state.
	have      bool
	version   uint64
	want      uint64
	stateBusy bool
	stateMore bool
	// resync makes the next fetched state win whatever its version: set
	// on every (re)connect, since a restarted server counts from 1 again.
	resync bool
	// frameVersion is the version of the newest state frame. Frames are
	// monotonic within one server process (also across reconnects), so a
	// frame going back means a new process. REST states are not compared
	// with frames: a frame polled before a REST read can arrive after it.
	frameVersion uint64
	seed         uint64
	panic        bool
	panicBusy    bool
	// panicUntil is when timed panic mode ends (server clock), or nil.
	panicUntil *time.Time
	// skew is the server clock minus the local clock, from the last
	// fetched state: countdowns are drawn against the server's clock.
	skew    time.Duration
	proxies []client.ProxyView
	rules   []client.Rule

	// Live data.
	stats   *client.Snapshot
	spark   map[string]*series
	hists   []map[string]hist
	log     *eventRing
	lastSeq uint64
	dropped uint64
	conn    connStatus

	logFilter client.Filter
	logScroll int

	// Selection.
	focus     pane
	proxyName string
	proxyIdx  int
	ruleName  string
	ruleIdx   int
	knobIdx   int
	pend      map[string]*pending

	// Modal state.
	mode          mode
	input         lineInput
	inputErr      string
	confirm       confirmKind
	confirmTarget string
	presets       []presetItem
	presetsBusy   bool
	pickIdx       int
	pickPreset    *presetItem
	proxyChoices  []string
	pickProxy     string
	pickName      string
	editRule      string
	// editExpires is the deadline of the rule when its edit started.
	editExpires *time.Time
	editDraft   []byte
	editErrs    []string
	editing     *editSession
	// overlayScroll is the first line shown by a text overlay.
	overlayScroll int

	status    string
	statusErr bool
	statusAt  time.Time

	// quitting is set while the last slider values are being sent before
	// the program ends.
	quitting bool

	// onPatch, when set, observes every merge patch flush sends (tests).
	onPatch func(rule string, patch map[string]any)
}

// modelOptions configures newModel.
type modelOptions struct {
	color    bool
	getenv   func(string) string
	now      func() time.Time
	schedule func(time.Duration, tea.Msg) tea.Cmd
}

// newModel returns a model talking to c. ctx bounds every request the
// model's commands make.
func newModel(ctx context.Context, c *client.Client, o modelOptions) *model {
	if o.getenv == nil {
		o.getenv = os.Getenv
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.schedule == nil {
		o.schedule = func(d time.Duration, msg tea.Msg) tea.Cmd { return after(ctx, d, msg) }
	}
	return &model{
		ctx:      ctx,
		c:        c,
		getenv:   o.getenv,
		now:      o.now,
		schedule: o.schedule,
		st:       newStyles(o.color),
		spark:    map[string]*series{},
		log:      newEventRing(logCapacity),
		pend:     map[string]*pending{},
		focus:    paneRules,
		conn:     connStatus{phase: connConnecting},
		width:    80,
		height:   24,
	}
}

// Init fetches the recent log and statistics; the stream follows.
func (m *model) Init() tea.Cmd {
	return tea.Batch(m.fetchLog(m.logFilter, 0, false), m.fetchStats())
}

// Update handles one message.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = max(msg.Width, 0), max(msg.Height, 0)
		return m, nil
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m, m.quit()
		}
		if m.quitting {
			if key.Matches(msg, defaultKeys.Quit) {
				return m, tea.Quit
			}
			return m, nil
		}
		return m, m.handleKey(msg)
	case quitTimeoutMsg:
		return m, tea.Quit
	case tea.PasteMsg:
		if m.inputMode() {
			m.input.update(msg)
			m.inputErr = ""
		}
		return m, nil
	case batchMsg:
		return m, m.handleBatch(msg)
	case stateMsg:
		return m, m.handleState(msg)
	case logMsg:
		m.handleLog(msg)
		return m, nil
	case statsMsg:
		if msg.err != nil {
			m.reportErr("stats", msg.err)
		} else if msg.s != nil {
			m.applyStats(msg.s)
		}
		return m, nil
	case sliderTickMsg:
		return m, m.handleTick(msg)
	case patchMsg:
		cmd := m.handlePatch(msg)
		if m.quitting && !m.unsent() {
			return m, tea.Quit
		}
		return m, cmd
	case toggleMsg:
		return m, m.handleToggle(msg)
	case panicMsg:
		return m, m.handlePanic(msg)
	case presetsMsg:
		return m, m.handlePresets(msg)
	case addRuleMsg:
		return m, m.handleAdd(msg)
	case deleteMsg:
		if msg.err != nil {
			m.reportErr("delete "+msg.rule, msg.err)
			return m, m.requestState()
		}
		delete(m.pend, msg.rule)
		m.setInfo("deleted rule " + msg.rule)
		return m, m.requestState()
	case resetMsg:
		if msg.err != nil {
			m.reportErr("reset", msg.err)
			return m, nil
		}
		m.spark = map[string]*series{}
		m.hists = nil
		m.setInfo("reset: every rule disabled, counters cleared")
		return m, m.requestState()
	case exportMsg:
		if msg.err != nil {
			m.reportErr("export", msg.err)
		} else {
			m.setInfo("configuration written to " + msg.path)
		}
		return m, nil
	case filterMsg:
		if msg.err != nil {
			m.reportErr("filter", msg.err)
		}
		return m, nil
	case editorDoneMsg:
		return m, m.handleEditorDone(msg)
	case putRuleMsg:
		return m, m.handlePut(msg)
	}
	return m, nil
}

// inputMode reports whether a text prompt has the keyboard.
func (m *model) inputMode() bool {
	switch m.mode {
	case modeFilter, modeRuleName, modeExport, modeRuleTTL, modePanicTTL:
		return true
	}
	return false
}

// serverNow is the local clock corrected to the server's.
func (m *model) serverNow() time.Time {
	return m.now().Add(m.skew)
}

// countdown renders the time left until t on the server's clock, rounded
// to seconds and never negative ("4m12s").
func (m *model) countdown(t time.Time) string {
	return max(t.Sub(m.serverNow()), 0).Round(time.Second).String()
}

// setInfo shows an informational status message.
func (m *model) setInfo(s string) {
	m.status, m.statusErr, m.statusAt = s, false, m.now()
}

// setErr shows an error status message.
func (m *model) setErr(s string) {
	m.status, m.statusErr, m.statusAt = s, true, m.now()
}

// reportErr shows err for operation what, unless the UI is shutting down.
func (m *model) reportErr(what string, err error) {
	if m.ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return
	}
	m.setErr(what + ": " + errText(err))
}

// --- server state ---------------------------------------------------------

// requestState fetches the state, at most one request at a time; a
// request made while one is running is repeated when it returns.
func (m *model) requestState() tea.Cmd {
	if m.stateBusy {
		m.stateMore = true
		return nil
	}
	m.stateBusy = true
	return m.fetchState()
}

func (m *model) handleState(msg stateMsg) tea.Cmd {
	m.stateBusy = false
	if msg.err != nil {
		m.reportErr("state", msg.err)
	} else if msg.st != nil && (m.resync || msg.st.Version >= m.version) {
		m.resync = false
		m.applyState(msg.st)
	}
	if m.stateMore || (msg.err == nil && m.want > m.version) {
		m.stateMore = false
		return m.requestState()
	}
	return nil
}

// applyState replaces the server state, keeping local values of rules
// whose edits are not acknowledged yet.
func (m *model) applyState(st *client.State) {
	m.have = true
	m.version = st.Version
	m.want = max(m.want, st.Version)
	m.seed = st.Seed
	if !st.Now.IsZero() {
		m.skew = st.Now.Sub(m.now())
	}
	if !m.panicBusy {
		m.panic = st.Panic
		m.panicUntil = st.PanicExpiresAt
	}
	m.proxies = st.Proxies
	local := make(map[string]*client.Rule, len(m.rules))
	for i := range m.rules {
		local[m.rules[i].Name] = &m.rules[i]
	}
	rs := st.Rules
	present := make(map[string]bool, len(rs))
	for i := range rs {
		present[rs[i].Name] = true
		p := m.pend[rs[i].Name]
		l := local[rs[i].Name]
		if p == nil || l == nil {
			continue
		}
		if p.overlays() {
			rs[i].Actions = l.Actions
			rs[i].Trigger = l.Trigger
		}
		if p.toggling {
			rs[i].Enabled = l.Enabled
		}
	}
	for name := range m.pend {
		if !present[name] {
			delete(m.pend, name)
		}
	}
	m.rules = rs
	m.fixSelection()
}

// restarted forgets everything tied to the previous server process: its
// events and sequence numbers, its rule set version, pending edits and
// the statistics window.
func (m *model) restarted() {
	m.log.reset()
	m.lastSeq, m.dropped, m.logScroll = 0, 0, 0
	m.version, m.want = 0, 0
	m.resync = true
	m.pend = map[string]*pending{}
	m.hists = nil
	m.spark = map[string]*series{}
	m.stats = nil
	m.setInfo("the snag server restarted; reloading")
}

// applyStats records a statistics snapshot. It reports whether the
// snapshot shows the server restarted (its event sequence went back).
func (m *model) applyStats(s *client.Snapshot) (restarted bool) {
	if m.stats != nil && s.Seq < m.lastSeq && s.Seq < m.stats.Seq {
		m.restarted()
		restarted = true
	}
	m.stats = s
	total := 0.0
	snap := make(map[string]hist, len(s.Proxies))
	for name, ps := range s.Proxies {
		total += ps.Rates.Requests
		if h, ok := histFrom(ps.Latency); ok {
			snap[name] = h
		}
		m.seriesFor(name).push(ps.Rates.Requests)
	}
	m.seriesFor("").push(total)
	m.hists = append(m.hists, snap)
	if len(m.hists) > sparkWindow+1 {
		m.hists = slices.Delete(m.hists, 0, len(m.hists)-(sparkWindow+1))
	}
	return restarted
}

// seriesFor returns the req/s series of a proxy ("" is the total).
func (m *model) seriesFor(name string) *series {
	if s, ok := m.spark[name]; ok {
		return s
	}
	if len(m.spark) >= maxSeriesKeys {
		// Forget proxies that no longer exist before adding more.
		for k := range m.spark {
			if k != "" && m.proxyIndex(k) < 0 {
				delete(m.spark, k)
			}
		}
		if len(m.spark) >= maxSeriesKeys {
			return newSeries(sparkWindow)
		}
	}
	s := newSeries(sparkWindow)
	m.spark[name] = s
	return s
}

// --- event stream ---------------------------------------------------------

func (m *model) handleBatch(b batchMsg) tea.Cmd {
	var cmds []tea.Cmd
	if b.conn != nil {
		wasLive := m.conn.phase == connLive
		m.conn = *b.conn
		if b.conn.phase == connLive && !wasLive {
			// (Re)connected: catch up on what happened while away. The
			// server may be a new process, so the next state wins.
			m.resync = true
			m.want = 0
			cmds = append(cmds, m.requestState(), m.fetchLog(m.logFilter, m.lastSeq, false))
		}
	}
	if b.state != nil {
		if !m.panicBusy {
			m.panic = b.state.panic
			m.panicUntil = b.state.panicUntil
		}
		if m.frameVersion != 0 && b.state.version < m.frameVersion {
			// Versions only grow within one server process.
			m.restarted()
			cmds = append(cmds, m.fetchLog(m.logFilter, 0, true))
		}
		m.frameVersion = b.state.version
		if b.state.version != m.version {
			m.want = max(m.want, b.state.version)
			cmds = append(cmds, m.requestState())
		}
	}
	for i := range b.events {
		m.addEvent(b.events[i])
	}
	m.dropped += b.dropped
	if b.stats != nil && m.applyStats(b.stats) {
		cmds = append(cmds, m.fetchLog(m.logFilter, 0, true), m.requestState())
	}
	return tea.Batch(cmds...)
}

// addEvent appends a streamed event, skipping duplicates.
func (m *model) addEvent(e client.Event) {
	if e.Seq != 0 && e.Seq <= m.lastSeq {
		return
	}
	m.log.push(e)
	if e.Seq > m.lastSeq {
		m.lastSeq = e.Seq
	}
	if m.logScroll > 0 {
		m.logScroll = min(m.logScroll+1, m.log.len())
	}
}

// handleLog merges backfilled events into the log in sequence order.
func (m *model) handleLog(msg logMsg) {
	if msg.err != nil {
		m.reportErr("log", msg.err)
		return
	}
	if msg.filter != m.logFilter {
		return // a newer filter is in effect
	}
	var all []client.Event
	for i := range m.log.len() {
		e := m.log.at(i)
		if msg.replace && !matchFilter(e, m.logFilter) {
			continue
		}
		all = append(all, *e)
	}
	all = append(all, msg.events...)
	slices.SortStableFunc(all, func(a, b client.Event) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case a.Seq > b.Seq:
			return 1
		}
		return 0
	})
	all = slices.CompactFunc(all, func(a, b client.Event) bool { return a.Seq != 0 && a.Seq == b.Seq })
	if len(all) > logCapacity {
		all = all[len(all)-logCapacity:]
	}
	m.log.reset()
	for _, e := range all {
		m.log.push(e)
		m.lastSeq = max(m.lastSeq, e.Seq)
	}
}

// matchFilter reports whether e passes f (the server's semantics: Rule
// also matches any applied rule).
func matchFilter(e *client.Event, f client.Filter) bool {
	if f.Proxy != "" && e.Proxy != f.Proxy {
		return false
	}
	if f.Kind != "" && e.Kind != f.Kind {
		return false
	}
	if f.Rule != "" && e.Rule != f.Rule {
		found := false
		for _, a := range e.Applied {
			if a.Rule == f.Rule {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// parseFilter reads "proxy=NAME rule=NAME kind=KIND" (any subset, any
// order; empty clears the filter).
func parseFilter(s string) (client.Filter, error) {
	var f client.Filter
	for tok := range strings.FieldsSeq(s) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || v == "" {
			return client.Filter{}, fmt.Errorf("%q: use proxy=NAME, rule=NAME or kind=KIND", tok)
		}
		if len(v) > client.MaxFilterValueBytes {
			return client.Filter{}, fmt.Errorf("%s: at most %d bytes", k, client.MaxFilterValueBytes)
		}
		switch k {
		case "proxy":
			f.Proxy = v
		case "rule":
			f.Rule = v
		case "kind":
			switch v {
			case client.KindFault, client.KindPass, client.KindConnOpen, client.KindConnClose, client.KindError, client.KindConfig:
				f.Kind = v
			default:
				return client.Filter{}, fmt.Errorf("kind must be fault, pass, conn_open, conn_close, error or config")
			}
		default:
			return client.Filter{}, fmt.Errorf("unknown filter key %q (proxy, rule, kind)", k)
		}
	}
	return f, nil
}

// formatFilter is the inverse of parseFilter.
func formatFilter(f client.Filter) string {
	var parts []string
	if f.Proxy != "" {
		parts = append(parts, "proxy="+f.Proxy)
	}
	if f.Rule != "" {
		parts = append(parts, "rule="+f.Rule)
	}
	if f.Kind != "" {
		parts = append(parts, "kind="+f.Kind)
	}
	return strings.Join(parts, " ")
}

// --- selection ------------------------------------------------------------

// proxyIndex returns the index of the proxy called name, or -1.
func (m *model) proxyIndex(name string) int {
	for i := range m.proxies {
		if m.proxies[i].Name == name {
			return i
		}
	}
	return -1
}

// selectedProxy returns the selected proxy, or nil.
func (m *model) selectedProxy() *client.ProxyView {
	if m.proxyIdx >= 0 && m.proxyIdx < len(m.proxies) {
		return &m.proxies[m.proxyIdx]
	}
	return nil
}

// visibleRules returns the indexes (into m.rules) of the rules shown for
// the selected proxy: its own and those on "*". With no proxies, all.
func (m *model) visibleRules() []int {
	p := m.selectedProxy()
	out := make([]int, 0, len(m.rules))
	for i := range m.rules {
		if p == nil || m.rules[i].Proxy == p.Name || m.rules[i].Proxy == "*" {
			out = append(out, i)
		}
	}
	return out
}

// selectedRule returns the selected rule (a pointer into m.rules), or nil.
func (m *model) selectedRule() *client.Rule {
	vis := m.visibleRules()
	if m.ruleIdx >= 0 && m.ruleIdx < len(vis) {
		return &m.rules[vis[m.ruleIdx]]
	}
	return nil
}

// ruleByName returns the rule called name, or nil.
func (m *model) ruleByName(name string) *client.Rule {
	for i := range m.rules {
		if m.rules[i].Name == name {
			return &m.rules[i]
		}
	}
	return nil
}

// fixSelection keeps the selection on the same proxy and rule by name
// after the lists changed, falling back to the nearest position.
func (m *model) fixSelection() {
	if i := m.proxyIndex(m.proxyName); i >= 0 {
		m.proxyIdx = i
	} else {
		m.proxyIdx = clampIdx(m.proxyIdx, len(m.proxies))
	}
	if p := m.selectedProxy(); p != nil {
		m.proxyName = p.Name
	} else {
		m.proxyName = ""
	}
	vis := m.visibleRules()
	idx := -1
	for j, i := range vis {
		if m.rules[i].Name == m.ruleName {
			idx = j
			break
		}
	}
	if idx < 0 {
		idx = clampIdx(m.ruleIdx, len(vis))
	}
	m.ruleIdx = idx
	name := ""
	if r := m.selectedRule(); r != nil {
		name = r.Name
	}
	if name != m.ruleName {
		m.knobIdx = 0
	}
	m.ruleName = name
}

// clampIdx clamps i into [0, n) (0 when n is 0).
func clampIdx(i, n int) int {
	if n <= 0 || i < 0 {
		return 0
	}
	if i >= n {
		return n - 1
	}
	return i
}

// move moves the selection of the focused pane by delta.
func (m *model) move(delta int) {
	if m.focus == paneProxies {
		if len(m.proxies) == 0 {
			return
		}
		m.proxyIdx = clampIdx(m.proxyIdx+delta, len(m.proxies))
		m.proxyName = m.proxies[m.proxyIdx].Name
	} else {
		n := len(m.visibleRules())
		if n == 0 {
			return
		}
		m.ruleIdx = clampIdx(m.ruleIdx+delta, n)
		if r := m.selectedRule(); r != nil {
			m.ruleName = r.Name
		}
	}
	m.fixSelection()
}

// --- keys -----------------------------------------------------------------

func (m *model) handleKey(k tea.KeyPressMsg) tea.Cmd {
	switch m.mode {
	case modeHelp:
		switch k.String() {
		case "esc", "?", "q", "enter":
			m.mode = modeNormal
		default:
			m.scrollOverlay(k)
		}
		return nil
	case modeFilter, modeExport, modeRuleName, modeRuleTTL, modePanicTTL:
		return m.handleInputKey(k)
	case modeConfirm:
		return m.handleConfirmKey(k)
	case modePresetPick:
		return m.handlePresetKey(k)
	case modeProxyPick:
		return m.handleProxyPickKey(k)
	case modeEditErrors:
		switch k.String() {
		case "e":
			m.mode = modeNormal
			return m.editSelected()
		case "esc", "q", "enter":
			m.mode = modeNormal
			m.editDraft, m.editErrs = nil, nil
			m.setInfo("edit discarded")
		default:
			m.scrollOverlay(k)
		}
		return nil
	}
	return m.handleNormalKey(k)
}

// scrollOverlay scrolls a text overlay (help, edit errors) that is taller
// than the screen.
func (m *model) scrollOverlay(k tea.KeyPressMsg) {
	page := max(m.overlayHeight()-5, 1)
	switch k.String() {
	case "up", "k":
		m.overlayScroll--
	case "down", "j":
		m.overlayScroll++
	case "pgup", "ctrl+u":
		m.overlayScroll -= page
	case "pgdown", "ctrl+d", "space":
		m.overlayScroll += page
	case "home", "g":
		m.overlayScroll = 0
	case "end", "G":
		m.overlayScroll = 1 << 30
	default:
		return
	}
	m.overlayScroll = max(m.overlayScroll, 0)
	if o := m.overlayLines(); o != nil {
		body, maxBody := m.overlayBody(o, m.overlayHeight())
		m.overlayScroll = min(m.overlayScroll, max(len(body)-maxBody, 0))
	}
}

func (m *model) handleNormalKey(k tea.KeyPressMsg) tea.Cmd {
	km := &defaultKeys
	if n := km.sliderSteps(k); n != 0 {
		return m.adjust(n)
	}
	page := max(m.logHeight()-1, 1)
	switch {
	case key.Matches(k, km.Quit):
		return m.quit()
	case key.Matches(k, km.Help):
		m.mode = modeHelp
		m.overlayScroll = 0
	case key.Matches(k, km.Up):
		m.move(-1)
	case key.Matches(k, km.Down):
		m.move(1)
	case key.Matches(k, km.Home):
		m.move(-1 << 20)
	case key.Matches(k, km.End):
		m.move(1 << 20)
	case key.Matches(k, km.FocusLeft):
		m.focus = paneProxies
	case key.Matches(k, km.FocusRight):
		m.focus = paneRules
	case key.Matches(k, km.NextKnob):
		m.cycleKnob(1)
	case key.Matches(k, km.PrevKnob):
		m.cycleKnob(-1)
	case key.Matches(k, km.Toggle):
		return m.toggle()
	case key.Matches(k, km.Panic):
		return m.togglePanic()
	case key.Matches(k, km.PanicFor):
		if m.panicBusy {
			return nil
		}
		m.mode = modePanicTTL
		m.input = newLineInput("panic for… (re-enables faults when it ends): ", "30s")
		m.inputErr = ""
	case key.Matches(k, km.New):
		return m.newRule()
	case key.Matches(k, km.Delete):
		r := m.selectedRule()
		if r == nil {
			m.setErr("no rule selected")
			return nil
		}
		m.mode, m.confirm, m.confirmTarget = modeConfirm, confirmDelete, r.Name
	case key.Matches(k, km.Reset):
		m.mode, m.confirm, m.confirmTarget = modeConfirm, confirmReset, ""
	case key.Matches(k, km.Edit):
		return m.editSelected()
	case key.Matches(k, km.Export):
		m.mode = modeExport
		m.input = newLineInput("export to: ", defaultExportPath)
		m.inputErr = ""
	case key.Matches(k, km.Filter):
		m.mode = modeFilter
		m.input = newLineInput("log filter (proxy=… rule=… kind=…): ", formatFilter(m.logFilter))
		m.inputErr = ""
	case key.Matches(k, km.LogBack):
		m.logScroll = min(m.logScroll+page, max(m.log.len()-1, 0))
	case key.Matches(k, km.LogFwd):
		m.logScroll = max(m.logScroll-page, 0)
	case key.Matches(k, km.Follow):
		m.logScroll = 0
	case key.Matches(k, km.Clear):
		m.status = ""
	}
	return nil
}

func (m *model) handleInputKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		switch m.mode {
		case modeRuleName:
			m.mode = modeProxyPick
		case modeRuleTTL:
			m.mode = modeRuleName
			m.input = newLineInput("rule name: ", m.pickName)
		default:
			m.mode = modeNormal
		}
		m.inputErr = ""
		return nil
	case "enter":
		return m.submitInput()
	}
	if m.input.update(k) {
		m.inputErr = ""
	}
	return nil
}

func (m *model) submitInput() tea.Cmd {
	v := m.input.Value()
	switch m.mode {
	case modeFilter:
		f, err := parseFilter(v)
		if err != nil {
			m.inputErr = err.Error()
			return nil
		}
		m.mode = modeNormal
		m.logFilter = f
		m.logScroll = 0
		if f == (client.Filter{}) {
			m.setInfo("log filter cleared")
		} else {
			m.setInfo("log filter: " + formatFilter(f))
		}
		return tea.Batch(m.sendFilter(f), m.fetchLog(f, 0, true))
	case modeExport:
		if v == "" {
			v = defaultExportPath
		}
		m.mode = modeNormal
		m.setInfo("exporting to " + v + "…")
		return m.sendExport(v)
	case modeRuleName:
		if !validName(v) {
			m.inputErr = "names are 1-63 of a-z, 0-9 and -, starting with a letter or digit"
			return nil
		}
		if m.ruleByName(v) != nil {
			m.inputErr = "a rule called " + v + " already exists"
			return nil
		}
		if m.pickPreset == nil {
			m.mode = modeNormal
			return nil
		}
		m.pickName = v
		m.mode = modeRuleTTL
		m.input = newLineInput("delete the rule after (e.g. 10m; empty: never): ", "")
		return nil
	case modeRuleTTL:
		ttl, err := parseTTL(v, true)
		if err != nil {
			m.inputErr = err.Error()
			return nil
		}
		p := m.pickPreset
		if p == nil {
			m.mode = modeNormal
			return nil
		}
		acts, err := copyActions(p.actions)
		if err != nil {
			m.inputErr = err.Error()
			return nil
		}
		r := client.Rule{
			Name:    m.pickName,
			Proxy:   m.pickProxy,
			Enabled: true,
			Trigger: p.trigger.DeepCopy(),
			Match:   p.match,
			Scope:   client.ScopeRule,
			Actions: acts,
		}
		if ttl > 0 {
			r.TTL = client.TTL(ttl)
		}
		m.mode = modeNormal
		m.setInfo("adding rule " + r.Name + "…")
		return m.sendAddRule(r)
	case modePanicTTL:
		ttl, err := parseTTL(v, false)
		if err != nil {
			m.inputErr = err.Error()
			return nil
		}
		if m.panicBusy {
			m.mode = modeNormal
			return nil
		}
		m.mode = modeNormal
		m.panicBusy = true
		m.panic = true
		return m.sendPanicFor(ttl)
	}
	return nil
}

// parseTTL reads a duration typed at a prompt ("30s", "10m"). An empty
// value is 0 when optional. The server checks the allowed range.
func parseTTL(s string, optional bool) (time.Duration, error) {
	if s == "" {
		if optional {
			return 0, nil
		}
		return 0, errors.New("type a duration such as 30s or 5m")
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a duration such as 30s or 5m", s)
	}
	return d, nil
}

// validName reports whether s is a valid rule name.
func validName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0:
		default:
			return false
		}
	}
	return true
}

func (m *model) handleConfirmKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "y", "Y":
		m.mode = modeNormal
		if m.confirm == confirmDelete {
			m.setInfo("deleting rule " + m.confirmTarget + "…")
			return m.sendDelete(m.confirmTarget)
		}
		m.setInfo("resetting…")
		return m.sendReset()
	case "n", "N", "esc", "q":
		m.mode = modeNormal
		m.setInfo("cancelled")
	}
	return nil
}

// cycleKnob selects the next or previous knob of the selected rule.
func (m *model) cycleKnob(d int) {
	r := m.selectedRule()
	if r == nil {
		return
	}
	n := len(knobsFor(r))
	if n == 0 {
		return
	}
	m.knobIdx = ((m.knobIdx+d)%n + n) % n
}

// --- rule edits -----------------------------------------------------------

func (m *model) pendFor(name string) *pending {
	p := m.pend[name]
	if p == nil {
		p = &pending{}
		m.pend[name] = p
	}
	return p
}

// toggle enables or disables the selected rule optimistically.
func (m *model) toggle() tea.Cmd {
	r := m.selectedRule()
	if r == nil {
		m.setErr("no rule selected")
		return nil
	}
	p := m.pendFor(r.Name)
	if p.toggling {
		m.setInfo("still updating " + r.Name + "…")
		return nil
	}
	r.Enabled = !r.Enabled
	p.toggling = true
	return m.sendToggle(r.Name, r.Enabled)
}

func (m *model) handleToggle(msg toggleMsg) tea.Cmd {
	if p := m.pend[msg.rule]; p != nil {
		p.toggling = false
	}
	r := m.ruleByName(msg.rule)
	if msg.err != nil {
		if r != nil && r.Enabled == msg.want {
			r.Enabled = !msg.want
		}
		m.reportErr(msg.rule, msg.err)
		return m.requestState()
	}
	if r != nil && msg.r != nil {
		r.Enabled = msg.r.Enabled
	}
	if msg.want {
		m.setInfo("rule " + msg.rule + " enabled")
	} else {
		m.setInfo("rule " + msg.rule + " disabled")
	}
	return nil
}

// adjust moves the selected rule's current knob and schedules the PATCH.
func (m *model) adjust(steps int) tea.Cmd {
	r := m.selectedRule()
	if r == nil {
		m.setErr("no rule selected")
		return nil
	}
	ks := knobsFor(r)
	if len(ks) == 0 {
		m.setInfo("rule " + r.Name + " has no adjustable value; press e to edit it")
		return nil
	}
	k := ks[clampIdx(m.knobIdx, len(ks))]
	v := k.value(r)
	nv := k.adjust(v, steps)
	if nv == v {
		m.setInfo(k.label + " is at its limit")
		return nil
	}
	k.set(r, nv)
	p := m.pendFor(r.Name)
	p.gen++
	if k.trigger {
		p.trigger = true
	} else {
		p.actions = true
	}
	p.state, p.err = pendWaiting, ""
	return m.schedule(sliderDebounce, sliderTickMsg{rule: r.Name, gen: p.gen})
}

func (m *model) handleTick(msg sliderTickMsg) tea.Cmd {
	p := m.pend[msg.rule]
	if p == nil || msg.gen != p.gen || !(p.actions || p.trigger) {
		return nil
	}
	if p.inflight {
		p.queued = true
		return nil
	}
	return m.flush(msg.rule)
}

// flush sends the rule's edited fields as one merge patch: the whole
// actions array (arrays replace whole) and/or the trigger's number.
func (m *model) flush(name string) tea.Cmd {
	p := m.pend[name]
	r := m.ruleByName(name)
	if p == nil {
		return nil
	}
	if r == nil {
		delete(m.pend, name)
		return nil
	}
	patch := map[string]any{}
	if p.actions {
		acts, err := copyActions(r.Actions)
		if err != nil {
			p.state, p.err = pendFailed, err.Error()
			return nil
		}
		patch["actions"] = acts
	}
	if p.trigger {
		patch["trigger"] = triggerPatch(r)
	}
	p.actions, p.trigger, p.queued = false, false, false
	p.inflight, p.sent = true, p.gen
	p.state = pendApplying
	if m.onPatch != nil {
		m.onPatch(name, patch)
	}
	return m.sendPatch(name, p.gen, patch)
}

func (m *model) handlePatch(msg patchMsg) tea.Cmd {
	p := m.pend[msg.rule]
	if p == nil {
		return nil
	}
	p.inflight = false
	if msg.err != nil {
		p.state, p.err = pendFailed, errText(msg.err)
		p.actions, p.trigger, p.queued = false, false, false
		m.reportErr(msg.rule, msg.err)
		// The server's values win again.
		return m.requestState()
	}
	switch {
	case p.queued:
		return m.flush(msg.rule)
	case p.actions || p.trigger:
		// Newer edits wait for their own debounce tick.
		p.state = pendWaiting
		return nil
	}
	p.state = pendApplied
	if r := m.ruleByName(msg.rule); r != nil && msg.r != nil {
		enabled := r.Enabled
		*r = *msg.r
		if p.toggling {
			r.Enabled = enabled
		}
	}
	return nil
}

// quit ends the program. Slider values not sent yet (their debounce has
// not fired, or they wait behind a PATCH in flight) are sent first; the
// program ends when every PATCH has returned, after quitGrace, or at a
// second quit key.
func (m *model) quit() tea.Cmd {
	if m.quitting {
		return tea.Quit
	}
	var cmds []tea.Cmd
	for name, p := range m.pend {
		switch {
		case !p.actions && !p.trigger:
		case p.inflight:
			p.queued = true
		default:
			if c := m.flush(name); c != nil {
				cmds = append(cmds, c)
			} else {
				p.actions, p.trigger = false, false
			}
		}
	}
	if !m.unsent() {
		return tea.Quit
	}
	m.quitting = true
	m.mode = modeNormal
	m.setInfo("sending slider changes before quitting… (q again quits now)")
	cmds = append(cmds, after(m.ctx, quitGrace, quitTimeoutMsg{}))
	return tea.Batch(cmds...)
}

// unsent reports whether a slider value is still on its way to the server.
func (m *model) unsent() bool {
	for _, p := range m.pend {
		if p.inflight || p.queued || p.actions || p.trigger {
			return true
		}
	}
	return false
}

// togglePanic flips panic mode.
func (m *model) togglePanic() tea.Cmd {
	if m.panicBusy {
		return nil
	}
	m.panicBusy = true
	m.panic = !m.panic
	m.panicUntil = nil
	return m.sendPanic(m.panic)
}

func (m *model) handlePanic(msg panicMsg) tea.Cmd {
	m.panicBusy = false
	if msg.err != nil {
		m.panic = !msg.want
		m.reportErr("panic", msg.err)
		return m.requestState()
	}
	if msg.st != nil {
		m.panic = msg.st.Panic
		m.panicUntil = msg.st.ExpiresAt
		m.want = max(m.want, msg.st.Version)
	}
	switch {
	case m.panic && m.panicUntil != nil:
		m.setErr("PANIC ON: every rule is bypassed; faults return in " + m.countdown(*m.panicUntil))
	case m.panic:
		m.setErr("PANIC ON: every rule is bypassed")
	default:
		m.setInfo("panic off: rules are active again")
	}
	return nil
}

// --- new rule from a preset -----------------------------------------------

func (m *model) newRule() tea.Cmd {
	if len(m.proxies) == 0 {
		m.setErr("no proxies: add one first (snag proxy add)")
		return nil
	}
	if m.presets != nil {
		m.mode, m.pickIdx = modePresetPick, 0
		return nil
	}
	if m.presetsBusy {
		return nil
	}
	m.presetsBusy = true
	m.setInfo("loading presets…")
	return m.fetchPresets()
}

func (m *model) handlePresets(msg presetsMsg) tea.Cmd {
	m.presetsBusy = false
	if msg.err != nil {
		m.reportErr("presets", msg.err)
		return nil
	}
	if msg.cat == nil {
		return nil
	}
	m.presets = buildPresets(msg.cat)
	if len(m.presets) == 0 {
		m.setErr("the server has no presets")
		return nil
	}
	if m.mode == modeNormal {
		m.mode, m.pickIdx = modePresetPick, 0
		m.status = ""
	}
	return nil
}

// buildPresets turns the catalog into picker items.
func buildPresets(cat *client.PresetCatalog) []presetItem {
	var out []presetItem
	for _, n := range cat.Network {
		desc := fmt.Sprintf("RTT %sms, down %skbps, up %skbps", fmtNum(n.RTTMS), fmtNum(n.DownKbps), fmtNum(n.UpKbps))
		out = append(out, presetItem{kind: "network", name: n.Name, desc: desc,
			actions: []client.Action{{Profile: &client.ProfileAction{Name: n.Name}}}})
	}
	for _, h := range cat.HTTP {
		acts, err := copyActions(h.Actions)
		if err != nil || len(acts) == 0 {
			continue
		}
		out = append(out, presetItem{kind: "http", name: h.Name, desc: h.Description,
			trigger: h.Trigger.DeepCopy(), actions: acts, protocols: actionProtocols(acts)})
	}
	for _, p := range cat.PG {
		desc := p.SQLState + " " + p.Description
		out = append(out, presetItem{kind: "pg", name: p.Name, desc: desc,
			actions:   []client.Action{{PGError: &client.PGErrorAction{Preset: p.Name}}},
			protocols: []client.Protocol{client.ProtocolPG}})
	}
	for _, p := range cat.Redis {
		out = append(out, presetItem{kind: "redis", name: p.Name, desc: p.Code + " " + p.Message,
			match:     client.Match{RedisCategory: p.Category, RedisCommand: p.Command},
			actions:   []client.Action{{RedisError: &client.RedisErrorAction{Preset: p.Name}}},
			protocols: []client.Protocol{client.ProtocolRedis}})
	}
	for _, p := range cat.MySQL {
		out = append(out, presetItem{kind: "mysql", name: p.Name, desc: fmt.Sprintf("%d %s", p.Errno, p.Message),
			actions:   []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: p.Name}}},
			protocols: []client.Protocol{client.ProtocolMySQL}})
	}
	return out
}

// actionProtocols intersects the protocols every action supports.
func actionProtocols(acts []client.Action) []client.Protocol {
	// Connection-phase actions apply to every protocol, so their list is
	// the full one.
	all := client.ActionKind("latency").Protocols()
	out := all
	for _, a := range acts {
		ps := a.Kind().Protocols()
		if a.Abort != nil {
			ps = nil
			if a.Abort.Status != 0 {
				ps = append(ps, client.ProtocolHTTP)
			}
			if a.Abort.Code != nil {
				ps = append(ps, client.ProtocolGRPC)
			}
		}
		out = slices.DeleteFunc(slices.Clone(out), func(p client.Protocol) bool { return !slices.Contains(ps, p) })
	}
	if len(out) == len(all) {
		return nil
	}
	return out
}

// compatible reports whether preset p can target protocol proto.
func (p *presetItem) compatible(proto client.Protocol) bool {
	return p.protocols == nil || slices.Contains(p.protocols, proto)
}

func (m *model) handlePresetKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc", "q":
		m.mode = modeNormal
	case "up", "k":
		m.pickIdx = clampIdx(m.pickIdx-1, len(m.presets))
	case "down", "j":
		m.pickIdx = clampIdx(m.pickIdx+1, len(m.presets))
	case "pgup":
		m.pickIdx = clampIdx(m.pickIdx-10, len(m.presets))
	case "pgdown":
		m.pickIdx = clampIdx(m.pickIdx+10, len(m.presets))
	case "enter", "space":
		if m.pickIdx >= len(m.presets) {
			return nil
		}
		p := &m.presets[m.pickIdx]
		var choices []string
		for i := range m.proxies {
			if p.compatible(m.proxies[i].Protocol) {
				choices = append(choices, m.proxies[i].Name)
			}
		}
		if p.protocols == nil {
			choices = append(choices, "*")
		}
		if len(choices) == 0 {
			m.setErr("no proxy can use preset " + p.name)
			return nil
		}
		m.pickPreset = p
		m.proxyChoices = choices
		m.pickIdx = max(slices.Index(choices, m.proxyName), 0)
		m.mode = modeProxyPick
	}
	return nil
}

func (m *model) handleProxyPickKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc", "q":
		m.mode = modePresetPick
		if m.pickPreset != nil {
			m.pickIdx = max(slices.IndexFunc(m.presets, func(p presetItem) bool { return p.name == m.pickPreset.name }), 0)
		}
	case "up", "k":
		m.pickIdx = clampIdx(m.pickIdx-1, len(m.proxyChoices))
	case "down", "j":
		m.pickIdx = clampIdx(m.pickIdx+1, len(m.proxyChoices))
	case "enter", "space":
		if m.pickIdx >= len(m.proxyChoices) || m.pickPreset == nil {
			return nil
		}
		m.pickProxy = m.proxyChoices[m.pickIdx]
		m.mode = modeRuleName
		m.input = newLineInput("rule name: ", m.uniqueName(strings.ReplaceAll(m.pickPreset.name, "_", "-")))
		m.inputErr = ""
	}
	return nil
}

// uniqueName returns base, or base-2, base-3... if taken.
func (m *model) uniqueName(base string) string {
	if len(base) > 60 {
		base = base[:60]
	}
	if m.ruleByName(base) == nil {
		return base
	}
	for i := 2; i < 1000; i++ {
		n := fmt.Sprintf("%s-%d", base, i)
		if m.ruleByName(n) == nil {
			return n
		}
	}
	return base
}

func (m *model) handleAdd(msg addRuleMsg) tea.Cmd {
	if msg.err != nil {
		m.reportErr("add rule", msg.err)
		return nil
	}
	if msg.r != nil {
		m.setInfo("added rule " + msg.r.Name)
		m.ruleName = msg.r.Name
		if msg.r.Proxy != "*" {
			m.proxyName = msg.r.Proxy
		}
		m.focus = paneRules
	}
	return m.requestState()
}

// --- YAML editing ---------------------------------------------------------

// editSelected opens the selected rule (or the draft that failed
// validation) in the editor.
func (m *model) editSelected() tea.Cmd {
	r := m.selectedRule()
	if r == nil {
		m.setErr("no rule selected")
		return nil
	}
	if m.editing != nil {
		return nil
	}
	data := m.editDraft
	if data == nil || m.editRule != r.Name {
		var err error
		if data, err = ruleYAML(*r); err != nil {
			m.setErr("cannot render the rule: " + err.Error())
			return nil
		}
		m.editDraft = nil
	}
	m.editRule = r.Name
	m.editExpires = nil
	if r.ExpiresAt != nil {
		t := r.ExpiresAt.Time()
		m.editExpires = &t
	}
	return m.startEdit(r.Name, data)
}

func (m *model) handleEditorDone(msg editorDoneMsg) tea.Cmd {
	m.editing = nil
	if msg.err != nil {
		m.reportErr("edit", msg.err)
		return nil
	}
	if bytes.Equal(msg.data, msg.orig) {
		m.editDraft = nil
		m.setInfo("no changes")
		return nil
	}
	r, err := decodeRuleYAML(msg.data)
	if err != nil {
		m.showEditErrors(msg.rule, msg.data, []string{err.Error()})
		return nil
	}
	if r.Name != "" && r.Name != msg.rule {
		m.showEditErrors(msg.rule, msg.data, []string{"name: cannot be changed here (it is " + msg.rule + ")"})
		return nil
	}
	m.editRule, m.editDraft = msg.rule, msg.data
	m.setInfo("saving rule " + msg.rule + "…")
	return m.sendPutRule(msg.rule, msg.data)
}

// showEditErrors keeps the edited text and lists its problems.
func (m *model) showEditErrors(rule string, data []byte, errs []string) {
	m.editRule, m.editDraft, m.editErrs = rule, data, errs
	m.mode = modeEditErrors
	m.overlayScroll = 0
}

func (m *model) handlePut(msg putRuleMsg) tea.Cmd {
	if msg.err != nil {
		if lines := validationLines(msg.err); lines != nil {
			m.showEditErrors(msg.rule, msg.data, lines)
			return nil
		}
		m.editRule, m.editDraft = msg.rule, msg.data
		if m.expiredWhileEditing(msg.err) {
			m.setErr("rule expired while editing; the draft is kept")
			return m.requestState()
		}
		m.reportErr("save "+msg.rule, msg.err)
		return nil
	}
	m.editDraft, m.editErrs = nil, nil
	delete(m.pend, msg.rule)
	if r := m.ruleByName(msg.rule); r != nil && msg.r != nil {
		*r = *msg.r
	}
	m.setInfo("rule " + msg.rule + " saved")
	return m.requestState()
}

// expiredWhileEditing reports whether a failed save hit a rule whose
// deadline passed: the server says so, or the rule is gone and the
// deadline it had when the edit started is over.
func (m *model) expiredWhileEditing(err error) bool {
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != 404 {
		return false
	}
	return ae.Message == "rule expired" || (m.editExpires != nil && !m.editExpires.After(m.serverNow()))
}
