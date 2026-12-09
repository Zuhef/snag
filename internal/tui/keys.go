package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
)

// keyMap is every key binding of the main screen. The help overlay and
// the footer hints are generated from it, so they never disagree with
// what the keys do.
type keyMap struct {
	Up, Down, Home, End    key.Binding
	FocusLeft, FocusRight  key.Binding
	NextKnob, PrevKnob     key.Binding
	Toggle                 key.Binding
	Dec, Inc, Dec10, Inc10 key.Binding
	Panic, PanicFor        key.Binding
	New, Delete, Edit      key.Binding
	Export, Reset, Filter  key.Binding
	LogBack, LogFwd        key.Binding
	Follow                 key.Binding
	Clear                  key.Binding
	Help, Quit             key.Binding
}

func b(keys []string, helpKey, desc string) key.Binding {
	return key.NewBinding(key.WithKeys(keys...), key.WithHelp(helpKey, desc))
}

// defaultKeys is the key map. The ×10 slider steps are the shifted forms
// of the step keys (_ for -, and > / < as shift+. / shift+,), because the
// + key is itself shift+= on most layouts.
var defaultKeys = keyMap{
	Up:         b([]string{"up", "k"}, "↑/k", "select the previous proxy or rule"),
	Down:       b([]string{"down", "j"}, "↓/j", "select the next proxy or rule"),
	Home:       b([]string{"home"}, "home", "select the first item"),
	End:        b([]string{"end"}, "end", "select the last item"),
	FocusLeft:  b([]string{"left", "h"}, "←/h", "focus the proxies"),
	FocusRight: b([]string{"right", "l"}, "→/l", "focus the rules"),
	NextKnob:   b([]string{"tab", "]"}, "tab/]", "next adjustable value of the rule"),
	PrevKnob:   b([]string{"shift+tab", "["}, "shift+tab/[", "previous adjustable value"),
	Toggle:     b([]string{"space"}, "space", "enable or disable the selected rule"),
	Dec:        b([]string{"-"}, "-", "slider one step down"),
	Inc:        b([]string{"+", "="}, "+/=", "slider one step up"),
	Dec10:      b([]string{"_", "<", "shift+-", "shift+_"}, "_/<", "slider ten steps down (shift)"),
	Inc10:      b([]string{">", "shift+=", "shift++"}, ">", "slider ten steps up (shift)"),
	Panic:      b([]string{"P"}, "P", "panic: bypass every rule (again to resume)"),
	PanicFor:   b([]string{"T"}, "T", "panic for a while (asks how long; faults return when it ends)"),
	New:        b([]string{"n"}, "n", "new rule from a preset"),
	Delete:     b([]string{"d"}, "d", "delete the selected rule (asks y/n)"),
	Edit:       b([]string{"e"}, "e", "edit the selected rule as YAML in $EDITOR"),
	Export:     b([]string{"s"}, "s", "export the running config to a YAML file"),
	Reset:      b([]string{"r"}, "r", "reset: disable every rule, clear counters (asks)"),
	Filter:     b([]string{"/"}, "/", "filter the log: proxy=NAME rule=NAME kind=KIND"),
	LogBack:    b([]string{"pgup", "ctrl+u"}, "pgup", "scroll the log back"),
	LogFwd:     b([]string{"pgdown", "ctrl+d"}, "pgdown", "scroll the log forward"),
	Follow:     b([]string{"f"}, "f", "follow the newest events"),
	Clear:      b([]string{"esc"}, "esc", "clear the status line"),
	Help:       b([]string{"?"}, "?", "this help"),
	Quit:       b([]string{"q", "ctrl+c"}, "q/ctrl+c", "quit"),
}

// all lists the bindings in help order.
func (k keyMap) all() []key.Binding {
	return []key.Binding{k.Up, k.Down, k.Home, k.End, k.FocusLeft, k.FocusRight, k.Toggle,
		k.Dec, k.Inc, k.Dec10, k.Inc10, k.NextKnob, k.PrevKnob, k.Panic, k.PanicFor, k.New, k.Delete, k.Edit,
		k.Export, k.Reset, k.Filter, k.LogBack, k.LogFwd, k.Follow, k.Clear, k.Help, k.Quit}
}

// short lists the bindings shown in the footer, most important first.
func (k keyMap) short() []key.Binding {
	// Help and quit come early so they survive a narrow footer.
	return []key.Binding{k.Up, k.FocusLeft, k.Toggle, k.Dec, k.Inc, k.NextKnob, k.Panic, k.Help,
		k.Quit, k.New, k.Delete, k.Edit, k.Export, k.Reset, k.Filter}
}

// helpText renders the help overlay lines.
func (k keyMap) helpText() []string {
	var out []string
	for _, kb := range k.all() {
		h := kb.Help()
		out = append(out, fmt.Sprintf("%-12s %s", h.Key, h.Desc))
	}
	return append(out, "",
		"Slider edits are sent 150 ms after the last key press as one",
		"update; the slider row shows pending, applying, applied or the",
		"server's error. Log kinds: FAULT pass ERROR open close cfg.")
}

// hints renders the footer's key summary.
func (k keyMap) hints() string {
	short := map[string]string{
		"↑/k": "↑↓ select", "←/h": "←→ pane", "space": "space on/off", "-": "-/+ adjust", "+/=": "",
		"tab/]": "tab knob", "P": "P panic", "n": "n new", "d": "d delete", "e": "e edit",
		"s": "s export", "r": "r reset", "/": "/ filter", "?": "? help", "q/ctrl+c": "q quit",
	}
	var parts []string
	for _, kb := range k.short() {
		if s := short[kb.Help().Key]; s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "  ")
}

// sliderSteps maps a key to a slider movement in steps (0: not a slider
// key). A shift modifier reported by the terminal on - or = also means
// ten steps.
func (k keyMap) sliderSteps(msg tea.KeyPressMsg) int {
	switch {
	case key.Matches(msg, k.Dec10):
		return -10
	case key.Matches(msg, k.Inc10):
		return 10
	case key.Matches(msg, k.Dec):
		if msg.Mod.Contains(tea.ModShift) {
			return -10
		}
		return -1
	case key.Matches(msg, k.Inc):
		if msg.Mod.Contains(tea.ModShift) && msg.Code == '=' && msg.Text == "=" {
			return 10
		}
		return 1
	}
	return 0
}
