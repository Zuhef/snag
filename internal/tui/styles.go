package tui

import (
	"charm.land/lipgloss/v2"
)

// styles holds every style the view uses. With colour disabled (NO_COLOR,
// or tests) only text attributes remain, and every meaning that colour
// carries is also spelled out in text ([x], FAULT, PANIC, ...).
type styles struct {
	header     lipgloss.Style
	panic      lipgloss.Style
	title      lipgloss.Style
	focusTitle lipgloss.Style
	selected   lipgloss.Style
	dim        lipgloss.Style
	ok         lipgloss.Style
	warn       lipgloss.Style
	bad        lipgloss.Style
	key        lipgloss.Style
	sliderOn   lipgloss.Style
	overlay    lipgloss.Style
	kindFault  lipgloss.Style
	kindPass   lipgloss.Style
	kindError  lipgloss.Style
	kindConn   lipgloss.Style
	kindConfig lipgloss.Style
}

// newStyles returns the styles for a colour or a plain terminal.
func newStyles(color bool) styles {
	n := lipgloss.NewStyle
	if !color {
		return styles{
			header:     n().Reverse(true),
			panic:      n().Reverse(true).Bold(true),
			title:      n().Bold(true),
			focusTitle: n().Bold(true).Underline(true),
			selected:   n().Reverse(true),
			dim:        n(),
			ok:         n(),
			warn:       n().Bold(true),
			bad:        n().Bold(true),
			key:        n().Bold(true),
			sliderOn:   n().Bold(true),
			overlay:    n(),
			kindFault:  n().Bold(true),
			kindPass:   n(),
			kindError:  n().Bold(true),
			kindConn:   n(),
			kindConfig: n(),
		}
	}
	c := lipgloss.Color
	return styles{
		header:     n().Foreground(c("15")).Background(c("57")).Bold(true),
		panic:      n().Foreground(c("15")).Background(c("160")).Bold(true),
		title:      n().Foreground(c("252")).Bold(true),
		focusTitle: n().Foreground(c("213")).Bold(true).Underline(true),
		selected:   n().Foreground(c("231")).Background(c("238")).Bold(true),
		dim:        n().Foreground(c("245")),
		ok:         n().Foreground(c("42")),
		warn:       n().Foreground(c("214")).Bold(true),
		bad:        n().Foreground(c("203")).Bold(true),
		key:        n().Foreground(c("213")).Bold(true),
		sliderOn:   n().Foreground(c("213")).Bold(true),
		overlay:    n().Foreground(c("252")),
		kindFault:  n().Foreground(c("203")).Bold(true),
		kindPass:   n().Foreground(c("42")),
		kindError:  n().Foreground(c("214")).Bold(true),
		kindConn:   n().Foreground(c("75")),
		kindConfig: n().Foreground(c("141")),
	}
}
