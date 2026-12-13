package httpx

import (
	"bytes"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"

	"github.com/zuhef/snag/internal/rules"
)

// mockTransport answers a request from the proxy's mock table before it
// reaches next, the upstream transport. The table comes from the rule set
// the request's rules were evaluated against. A request no route matches
// goes to next, unless the table blocks unmatched requests or the proxy
// has no upstream: then Unmatched answers it.
//
// It leaves the request body to ReverseProxy, which closes it after the
// response (see Mocks in the package doc for what net/http does with it).
type mockTransport struct {
	h    *handler
	next http.RoundTripper
}

// noTableReply answers an upstream-less proxy whose rule set has no mock
// table for it, as while a commit replaces the proxy: the default
// Unmatched.
var noTableReply = func() *rules.MockReply {
	mt, _ := rules.CompileMocks(&rules.Config{Proxies: []rules.ProxySpec{{Name: "x", Mock: &rules.MockSpec{}}}}, nil, nil)
	return mt.Mock("x").Unmatched
}()

// RoundTrip implements http.RoundTripper.
func (m mockTransport) RoundTrip(out *http.Request) (*http.Response, error) {
	st := stateFrom(out.Context())
	if st == nil {
		return m.next.RoundTrip(out)
	}
	tab := st.rs.Mock(m.h.env.Spec.Name)
	noUpstream := m.h.upstream == ""
	if tab == nil && !noUpstream {
		return m.next.RoundTrip(out)
	}
	hide := st.rs.TriggerHeaders(m.h.env.Spec.Name)
	get := headerAccessor(st.req)
	header := func(name string) (string, bool) {
		// Trigger headers never reach the upstream, so a mock never sees them.
		if slices.ContainsFunc(hide, func(k string) bool { return strings.EqualFold(k, name) }) {
			return "", false
		}
		return get(name)
	}
	var (
		rep *rules.MockReply
		hit uint64
	)
	switch e := tab.Match(&rules.Facts{Method: st.method, Path: st.req.URL.Path, Host: st.host, Header: header}); {
	case e != nil:
		rep, hit = e.Next()
		st.mockRoute = e.Name
	case noUpstream || tab.Block:
		rep, st.mockMiss = noTableReply, true
		if tab != nil {
			rep = tab.Unmatched
		}
	default:
		return m.next.RoundTrip(out)
	}
	st.mockReply = rep
	st.unforwarded()

	hdr := rep.Header.Clone() // shared by every request
	body := rep.Body          // shared too: only ever read
	if rep.Templated() {
		// Each name is joined once: a template may name a header up to its
		// placeholder cap, and the client sets the header's size.
		var seen map[string]string
		body = rep.Render(&rules.MockRequest{
			Method: st.method,
			Path:   st.req.URL.Path,
			Host:   st.host,
			Query:  st.req.URL.Query(),
			Header: func(name string) string {
				k := textproto.CanonicalMIMEHeaderKey(name)
				v, ok := seen[k]
				if !ok {
					v, _ = header(name)
					if seen == nil {
						seen = make(map[string]string)
					}
					seen[k] = v
				}
				return v
			},
			ID:    st.reqID,
			Route: st.mockRoute,
			Hit:   hit,
		}, hdr)
	}
	resp := &http.Response{
		Status:     strconv.Itoa(rep.Status) + " " + http.StatusText(rep.Status),
		StatusCode: rep.Status,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Body:       http.NoBody,
		Request:    out,
	}
	// net/http drops the length of a 204 or 304, whose body is empty.
	resp.ContentLength = int64(len(body))
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	if out.Method != http.MethodHead {
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return resp, nil
}
