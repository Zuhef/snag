// Package skill holds SKILL.md, the instruction file that "snag skill"
// prints and installs.
package skill

import (
	"bytes"
	_ "embed"
)

//go:embed SKILL.md
var content []byte

// Content returns a copy of the embedded SKILL.md.
func Content() []byte { return bytes.Clone(content) }
