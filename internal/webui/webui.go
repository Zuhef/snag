// Package webui embeds the built web dashboard (web/ → internal/webui/dist).
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the dashboard files rooted at dist/ (index.html, assets/...).
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		// dist is embedded at compile time; Sub only fails on an invalid
		// path literal, which would be a programming error.
		panic(err)
	}
	return sub
}
