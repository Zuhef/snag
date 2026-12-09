package rules

import (
	"fmt"
	"strings"

	"github.com/zuhef/snag/internal/presets"
)

// HTTPPresetInfo is an HTTP preset with its trigger and actions decoded.
type HTTPPresetInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Trigger     Trigger  `json:"trigger,omitzero"`
	Actions     []Action `json:"actions"`
}

// PresetCatalog lists every preset for the control API (GET /v1/presets).
type PresetCatalog struct {
	Network []presets.NetworkProfile `json:"network"`
	HTTP    []HTTPPresetInfo         `json:"http"`
	PG      []presets.PGPreset       `json:"pg"`
}

// ListPresets returns all presets with HTTP presets decoded into typed
// triggers and actions. Presets that fail to decode (a programming error,
// covered by tests) are omitted.
func ListPresets() PresetCatalog {
	c := PresetCatalog{
		Network: presets.NetworkProfiles(),
		HTTP:    []HTTPPresetInfo{},
		PG:      presets.PGPresets(),
	}
	for _, p := range presets.HTTPPresets() {
		t, acts, err := PresetActions(p.Name)
		if err != nil {
			continue
		}
		c.HTTP = append(c.HTTP, HTTPPresetInfo{Name: p.Name, Description: p.Description, Trigger: t, Actions: acts})
	}
	return c
}

// PresetActions returns the trigger and actions a preset applies:
// a network preset is a profile action, a pg preset a pg_error with that
// preset, an HTTP preset its decoded fragment. The trigger is empty
// (always) unless the preset defines one.
func PresetActions(name string) (Trigger, []Action, error) {
	kind, ok := presets.Lookup(name)
	if !ok {
		return Trigger{}, nil, fmt.Errorf("unknown preset %q", name)
	}
	switch kind {
	case presets.KindNetwork:
		return Trigger{}, []Action{{Profile: &ProfileAction{Name: name}}}, nil
	case presets.KindPG:
		return Trigger{}, []Action{{PGError: &PGErrorAction{Preset: name}}}, nil
	}
	p, _ := presets.HTTP(name)
	var t Trigger
	if p.Trigger != "" {
		if err := DecodeYAML([]byte(p.Trigger), &t); err != nil {
			return Trigger{}, nil, fmt.Errorf("preset %q trigger: %w", name, err)
		}
	}
	var acts []Action
	if err := DecodeYAML([]byte(p.Actions), &acts); err != nil {
		return Trigger{}, nil, fmt.Errorf("preset %q actions: %w", name, err)
	}
	return t, acts, nil
}

// PresetRule builds an enabled rule named ruleName on proxy that applies the
// named preset. An empty ruleName defaults to the preset name with '_'
// replaced by '-'. The rule is not validated; validate it as part of a
// Config (the preset's protocol must match the proxy's).
func PresetRule(preset, proxy, ruleName string) (Rule, error) {
	t, acts, err := PresetActions(preset)
	if err != nil {
		return Rule{}, err
	}
	if ruleName == "" {
		ruleName = strings.ReplaceAll(preset, "_", "-")
	}
	return Rule{
		Name:    ruleName,
		Proxy:   proxy,
		Enabled: true,
		Trigger: t,
		Scope:   ScopeRule,
		Actions: acts,
	}, nil
}
