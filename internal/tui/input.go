package tui

import (
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
)

// maxInputRunes bounds what a prompt accepts.
const maxInputRunes = 1024

// lineInput is a single-line text field: printable text only (pasted or
// typed control and format characters are dropped), with a cursor and
// the usual editing keys.
type lineInput struct {
	prompt string
	value  []rune
	pos    int
}

// newLineInput returns a field with the given prompt and initial value,
// the cursor at the end.
func newLineInput(prompt, value string) lineInput {
	in := lineInput{prompt: prompt}
	in.set(value)
	return in
}

// set replaces the value and moves the cursor to the end.
func (in *lineInput) set(v string) {
	rs := []rune(clean(v))
	if len(rs) > maxInputRunes {
		rs = rs[:maxInputRunes]
	}
	in.value = rs
	in.pos = len(rs)
}

// Value returns the text, trimmed of surrounding spaces.
func (in *lineInput) Value() string { return strings.TrimSpace(string(in.value)) }

// insert adds text at the cursor after cleaning it.
func (in *lineInput) insert(s string) {
	rs := []rune(clean(s))
	if room := maxInputRunes - len(in.value); len(rs) > room {
		if room <= 0 {
			return
		}
		rs = rs[:room]
	}
	v := make([]rune, 0, len(in.value)+len(rs))
	v = append(v, in.value[:in.pos]...)
	v = append(v, rs...)
	v = append(v, in.value[in.pos:]...)
	in.value = v
	in.pos += len(rs)
}

// update applies an editing key or paste. It reports whether msg was
// consumed.
func (in *lineInput) update(msg tea.Msg) bool {
	switch msg := msg.(type) {
	case tea.PasteMsg:
		in.insert(msg.Content)
		return true
	case tea.KeyPressMsg:
		switch msg.String() {
		case "left", "ctrl+b":
			if in.pos > 0 {
				in.pos--
			}
		case "right", "ctrl+f":
			if in.pos < len(in.value) {
				in.pos++
			}
		case "home", "ctrl+a":
			in.pos = 0
		case "end", "ctrl+e":
			in.pos = len(in.value)
		case "backspace", "ctrl+h":
			if in.pos > 0 {
				in.value = append(in.value[:in.pos-1], in.value[in.pos:]...)
				in.pos--
			}
		case "delete", "ctrl+d":
			if in.pos < len(in.value) {
				in.value = append(in.value[:in.pos], in.value[in.pos+1:]...)
			}
		case "ctrl+u":
			in.value = append([]rune{}, in.value[in.pos:]...)
			in.pos = 0
		case "ctrl+k":
			in.value = in.value[:in.pos]
		case "ctrl+w", "alt+backspace":
			i := in.pos
			for i > 0 && in.value[i-1] == ' ' {
				i--
			}
			for i > 0 && in.value[i-1] != ' ' {
				i--
			}
			in.value = append(in.value[:i], in.value[in.pos:]...)
			in.pos = i
		default:
			if msg.Text != "" && msg.Mod&^tea.ModShift == 0 && utf8.ValidString(msg.Text) {
				in.insert(msg.Text)
				return true
			}
			return false
		}
		return true
	}
	return false
}

// view renders the prompt and the visible part of the value in w cells,
// with the cursor shown as a reversed cell. The returned text is clean
// apart from the cursor's own styling.
func (in *lineInput) view(w int, cursor func(string) string) string {
	prompt := trunc(clean(in.prompt), w)
	room := w - width(prompt) - 1
	if room < 1 {
		return pad(prompt, w)
	}
	// Scroll so the cursor stays visible.
	start := 0
	for width(string(in.value[start:in.pos])) > room-1 && start < in.pos {
		start++
	}
	before := string(in.value[start:in.pos])
	var at, after string
	if in.pos < len(in.value) {
		at = string(in.value[in.pos])
		after = string(in.value[in.pos+1:])
	} else {
		at = " "
	}
	rest := room - width(before) - width(at)
	after = trunc(after, max(rest, 0))
	line := prompt + before + cursor(at) + after
	used := width(prompt) + width(before) + width(at) + width(after)
	if used < w {
		line += strings.Repeat(" ", w-used)
	}
	return line
}
