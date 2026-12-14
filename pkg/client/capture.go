package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// Capture types: a capture records the HTTP exchanges of one proxy, or of
// every http proxy, as redacted HAR entries in a bounded store.
type (
	// CaptureSpec is one capture of the config. Enabled must be set
	// explicitly in Go literals (the zero value means disabled).
	CaptureSpec = rules.CaptureSpec
	// CaptureRedact names headers and parameters hidden on top of the
	// ones that always are.
	CaptureRedact = rules.CaptureRedact
	// CaptureStatus is a capture's state and counters.
	CaptureStatus = har.Status
)

// CaptureView is a capture as the API returns it: its CaptureSpec plus
// its runtime status under "status". Send its CaptureSpec, not the view, back.
type CaptureView struct {
	CaptureSpec
	Status CaptureStatus `json:"status"`
}

// UnmarshalJSON decodes a CaptureView: "status" into Status and every
// other member into the CaptureSpec (whose strict decoder would otherwise
// reject "status").
func (v *CaptureView) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	var st CaptureStatus
	if s, ok := raw["status"]; ok {
		if err := json.Unmarshal(s, &st); err != nil {
			return err
		}
		delete(raw, "status")
	}
	rest, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var spec CaptureSpec
	if err := json.Unmarshal(rest, &spec); err != nil {
		return err
	}
	v.CaptureSpec, v.Status = spec, st
	return nil
}

func capturePath(name string) (string, error) { return namePath("/v1/captures", "capture", name) }

// Captures lists every capture of the config in order with its status
// (GET /v1/captures).
func (c *Client) Captures(ctx context.Context) ([]CaptureView, error) {
	var out []CaptureView
	if err := c.doJSON(ctx, http.MethodGet, "/v1/captures", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Capture returns one capture with its status (GET /v1/captures/{name}).
func (c *Client) Capture(ctx context.Context, name string) (*CaptureView, error) {
	return c.captureCall(ctx, http.MethodGet, name, "", nil)
}

// AddCapture adds a capture (POST /v1/captures) and returns it as stored,
// in one commit. Note that a CaptureSpec literal with Enabled false is
// created disabled. A duplicate name is a conflict; an invalid capture a
// validation error with paths relative to it.
func (c *Client) AddCapture(ctx context.Context, s CaptureSpec) (*CaptureView, error) {
	var out CaptureView
	if err := c.doJSON(ctx, http.MethodPost, "/v1/captures", nil, s, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddCaptureYAML is AddCapture with a YAML document holding one capture.
// Fields left out take their defaults (enabled: true).
func (c *Client) AddCaptureYAML(ctx context.Context, doc []byte) (*CaptureView, error) {
	var out CaptureView
	if err := c.doYAML(ctx, http.MethodPost, "/v1/captures", doc, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutCapture replaces the capture called name, keeping its position
// (PUT /v1/captures/{name}). s.Name must be empty or equal to name.
// Tightening it (a redact name added, bodies turned off, or max_body_bytes
// lowered while bodies is on) clears its entries.
func (c *Client) PutCapture(ctx context.Context, name string, s CaptureSpec) (*CaptureView, error) {
	return c.captureCall(ctx, http.MethodPut, name, "", s)
}

// PatchCapture applies an RFC 7396 JSON merge patch to the capture called
// name (PATCH /v1/captures/{name}) and returns the result. Objects merge
// and null deletes a member; arrays such as redact.headers are replaced
// whole. The name cannot be changed (validation error on field "name").
// A patch that tightens the capture clears its entries, as PutCapture.
func (c *Client) PatchCapture(ctx context.Context, name string, patch map[string]any) (*CaptureView, error) {
	path, err := capturePath(name)
	if err != nil {
		return nil, err
	}
	if patch == nil {
		return nil, fmt.Errorf("snag client: nil merge patch")
	}
	body, err := encodeBody(patch)
	if err != nil {
		return nil, err
	}
	data, err := c.doRaw(ctx, request{method: http.MethodPatch, path: path, body: body, contentType: "application/merge-patch+json"})
	if err != nil {
		return nil, err
	}
	var out CaptureView
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("snag client: decoding PATCH %s response: %w", path, err)
	}
	return &out, nil
}

// DeleteCapture removes a capture and its entries
// (DELETE /v1/captures/{name}).
func (c *Client) DeleteCapture(ctx context.Context, name string) error {
	path, err := capturePath(name)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

// EnableCapture starts recording (POST /v1/captures/{name}/enable).
func (c *Client) EnableCapture(ctx context.Context, name string) (*CaptureView, error) {
	return c.captureCall(ctx, http.MethodPost, name, "/enable", nil)
}

// DisableCapture stops recording and keeps the entries
// (POST /v1/captures/{name}/disable).
func (c *Client) DisableCapture(ctx context.Context, name string) (*CaptureView, error) {
	return c.captureCall(ctx, http.MethodPost, name, "/disable", nil)
}

// ClearCapture removes the entries of the capture called name with a
// sequence number up to through, or all of them when through is 0
// (POST /v1/captures/{name}/clear), and returns the capture after the
// clear. The version does not change.
func (c *Client) ClearCapture(ctx context.Context, name string, through uint64) (*CaptureView, error) {
	path, err := capturePath(name)
	if err != nil {
		return nil, err
	}
	var q url.Values
	if through != 0 {
		q = url.Values{"through": {strconv.FormatUint(through, 10)}}
	}
	var out CaptureView
	if err := c.doJSON(ctx, http.MethodPost, path+"/clear", q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) captureCall(ctx context.Context, method, name, verb string, in any) (*CaptureView, error) {
	path, err := capturePath(name)
	if err != nil {
		return nil, err
	}
	var out CaptureView
	if err := c.doJSON(ctx, method, path+verb, nil, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// harEnd ends every whole HAR document the API writes.
const harEnd = "]}}\n"

// DownloadHAR streams the capture called name to w as one HAR 1.2
// document (GET /v1/captures/{name}/har) and returns the last sequence
// number the capture had handed out when the document was taken. It is
// bounded by ctx, not by the REST timeout, and by WithMaxHARBytes.
//
// It returns an error unless the whole document arrived: w then holds a
// partial document to discard. A download is cut off when the capture is
// removed or its redaction tightened meanwhile, and when the server
// shuts down. Only one download runs at a time: another waits a while,
// then fails with a 503 APIError whose RetryAfter says when to retry.
//
// To remove what was downloaded, call ClearCapture(ctx, name, seq) once
// the document is safely stored, and only when seq > 0 (0 would clear
// entries recorded since). Entries recorded after the download are kept.
func (c *Client) DownloadHAR(ctx context.Context, name string, w io.Writer) (seq uint64, err error) {
	path, err := capturePath(name)
	if err != nil {
		return 0, err
	}
	path += "/har"
	resp, err := c.send(ctx, request{method: http.MethodGet, path: path, stream: true})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	seq, err = strconv.ParseUint(resp.Header.Get("X-Snag-Capture-Seq"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("snag client: GET %s: missing or invalid X-Snag-Capture-Seq", path)
	}
	tw := &tailWriter{w: w}
	n, err := io.Copy(tw, io.LimitReader(resp.Body, c.maxHAR+1))
	switch {
	case err != nil:
		return 0, fmt.Errorf("snag client: GET %s: %w", path, redactURLError(err))
	case n > c.maxHAR:
		return 0, fmt.Errorf("snag client: GET %s: HAR document exceeds %d bytes", path, c.maxHAR)
	case string(tw.tail) != harEnd:
		return 0, fmt.Errorf("snag client: GET %s: %w", path, errHARIncomplete)
	}
	return seq, nil
}

var errHARIncomplete = errors.New("HAR document incomplete")

// tailWriter writes to w and keeps the last len(harEnd) bytes written.
type tailWriter struct {
	w    io.Writer
	tail []byte
}

func (t *tailWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	t.tail = append(t.tail, p[max(0, n-len(harEnd)):n]...)
	t.tail = t.tail[max(0, len(t.tail)-len(harEnd)):]
	return n, err
}
