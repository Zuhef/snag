package api

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// clearSiteData is the Clear-Site-Data value snag sends on a successful
// dashboard login, on dashboard 401s and to service worker script
// fetches. The dashboard origin (http://127.0.0.1:<port>) belongs to
// whatever listened on that port before, for example another local
// user's process while snag was down; such a page can leave a service
// worker or long-lived cache entries (the asset names are predictable)
// that would run in the real dashboard. "cache" and "storage" (which
// includes service worker registrations) wipe that; cookies are kept, so
// the session cookie set by the same response survives.
const clearSiteData = `"cache", "storage"`

// isDashboardPath reports whether p is served by the dashboard (not the
// REST API, /metrics or /auth).
func isDashboardPath(p string) bool {
	for _, prefix := range []string{"/v1", "/metrics", "/auth"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return false
		}
	}
	return true
}

var (
	// uiTagRE matches script and link start tags of index.html.
	uiTagRE = regexp.MustCompile(`(?i)<(?:script|link)\b[^>]*>`)
	// uiAssetAttrRE matches the src or href attribute of a tag naming a
	// built asset (quoted or not).
	uiAssetAttrRE = regexp.MustCompile(`(?i)\s(?:src|href)\s*=\s*(?:"(/assets/[^"]*)"|'(/assets/[^']*)'|(/assets/[^\s"'>]+))`)
	// uiTagNameEndRE finds the end of a tag's name.
	uiTagNameEndRE = regexp.MustCompile(`^<[a-zA-Z]+`)
)

// addIntegrity adds Subresource Integrity (sha384 of the file in ui) to
// every script and link tag of page that loads a file under /assets/ and
// has no integrity attribute yet. With it, a cache entry an earlier
// occupant of the port planted under a predictable asset name fails the
// check instead of running in the dashboard origin. Tags naming files
// that do not exist are left alone.
func addIntegrity(ui fs.FS, page []byte) []byte {
	return uiTagRE.ReplaceAllFunc(page, func(tag []byte) []byte {
		if bytes.Contains(bytes.ToLower(tag), []byte("integrity")) {
			return tag
		}
		m := uiAssetAttrRE.FindSubmatch(tag)
		if m == nil {
			return tag
		}
		name := strings.TrimPrefix(string(m[1])+string(m[2])+string(m[3]), "/")
		if !fs.ValidPath(name) {
			return tag
		}
		data, err := fs.ReadFile(ui, name)
		if err != nil {
			return tag
		}
		sum := sha512.Sum384(data)
		i := len(uiTagNameEndRE.Find(tag))
		out := make([]byte, 0, len(tag)+80)
		out = append(out, tag[:i]...)
		out = append(out, ` integrity="sha384-`...)
		out = append(out, base64.StdEncoding.EncodeToString(sum[:])...)
		out = append(out, '"')
		return append(out, tag[i:]...)
	})
}

// uiIndex returns index.html with Subresource Integrity added, computed
// once (the UI file system is the immutable embedded build).
func (s *Server) uiIndex() ([]byte, error) {
	s.indexOnce.Do(func() {
		var page []byte
		page, s.indexErr = fs.ReadFile(s.opts.UI, "index.html")
		if s.indexErr == nil {
			s.indexPage = addIntegrity(s.opts.UI, page)
		}
	})
	return s.indexPage, s.indexErr
}

// uiContentTypes maps dashboard file extensions to their Content-Type.
// With nosniff a wrong type breaks the page, so it is explicit rather
// than taken from the system MIME database.
var uiContentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json",
	".map":         "application/json",
	".webmanifest": "application/manifest+json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".avif":        "image/avif",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".ttf":         "font/ttf",
	".otf":         "font/otf",
	".txt":         "text/plain; charset=utf-8",
	".wasm":        "application/wasm",
}

func uiContentType(name string) string {
	if ct, ok := uiContentTypes[strings.ToLower(path.Ext(name))]; ok {
		return ct
	}
	return "application/octet-stream"
}

// handleUI serves the embedded dashboard: existing files as they are,
// missing files under /assets/ as 404, and every other unknown path as
// index.html so client-side routes work. Directories are never listed.
func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if !s.opts.ServeUI {
		writeError(w, http.StatusNotFound, "", "not found")
		return
	}
	if !allowRead(w, r) {
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	if fs.ValidPath(name) && s.serveUIFile(w, r, name) {
		return
	}
	if name == "assets" || strings.HasPrefix(name, "assets/") {
		writeError(w, http.StatusNotFound, "", "not found")
		return
	}
	if !s.serveUIFile(w, r, "index.html") {
		writeError(w, http.StatusNotFound, "", "dashboard not built")
	}
}

// serveUIFile serves the regular file name from the UI file system and
// reports whether it did.
func (s *Server) serveUIFile(w http.ResponseWriter, r *http.Request, name string) bool {
	f, err := s.opts.UI.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	h := w.Header()
	h.Set("Content-Type", uiContentType(name))
	if strings.HasPrefix(name, "assets/") {
		// Built assets carry a content hash in their name, and
		// index.html loads them with Subresource Integrity.
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	if name == "index.html" {
		page, err := s.uiIndex()
		if err != nil {
			h.Del("Content-Type")
			h.Del("Cache-Control")
			return false
		}
		http.ServeContent(w, r, "", fi.ModTime(), bytes.NewReader(page))
		return true
	}
	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, "", fi.ModTime(), rs)
		return true
	}
	data, err := io.ReadAll(io.LimitReader(f, fi.Size()+1))
	if err != nil {
		h.Del("Content-Type")
		h.Del("Cache-Control")
		return false
	}
	http.ServeContent(w, r, "", fi.ModTime(), bytes.NewReader(data))
	return true
}
