package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/zuhef/snag/internal/rules"
)

// MaxBodyBytes is the largest request body the API accepts.
const MaxBodyBytes = 1 << 20

// ErrorBody is the JSON shape of every API error response. Field names
// the offending field path when there is one. Errors lists every problem
// of a 422 validation failure.
type ErrorBody struct {
	Error  string             `json:"error"`
	Field  string             `json:"field,omitempty"`
	Errors []rules.FieldError `json:"errors,omitempty"`
}

// apiError is an error that carries its HTTP status. Mutators passed to
// Engine.Apply return it to map "not found" and "conflict" cleanly.
type apiError struct {
	status int
	msg    string
	field  string
	// own makes a 422 report msg as its top-level "error" instead of
	// "validation failed" (the errors list is the same).
	own bool
}

func (e *apiError) Error() string { return e.msg }

func errStatus(status int, field, format string, args ...any) *apiError {
	return &apiError{status: status, field: field, msg: fmt.Sprintf(format, args...)}
}

// encodeFailedBody is the 500 body written when a response cannot be
// encoded.
const encodeFailedBody = `{"error":"internal error: response encoding failed"}` + "\n"

// writeJSON encodes v as the response body with the given status. The
// encoder escapes HTML-significant characters, so values that come from
// the request are never echoed unescaped.
func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(v); err != nil {
		status = http.StatusInternalServerError
		buf.Reset()
		buf.WriteString(encodeFailedBody)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// writeError writes an ErrorBody.
func writeError(w http.ResponseWriter, status int, field, msg string) {
	writeJSON(w, status, ErrorBody{Error: msg, Field: field})
}

// writeErr maps err to a response: an apiError keeps its status,
// ValidationErrors become 422 with the full list (paths relative to the
// object the request addressed when prefix is set), and anything else is a
// 500 with a generic message.
func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error, prefix string) {
	var ae *apiError
	if errors.As(err, &ae) {
		if ae.status == http.StatusUnprocessableEntity {
			errs := []rules.FieldError{{Field: ae.field, Message: ae.msg}}
			if ae.own {
				writeJSON(w, ae.status, ErrorBody{Error: ae.msg, Field: ae.field, Errors: errs})
				return
			}
			writeValidation(w, errs)
			return
		}
		writeError(w, ae.status, ae.field, ae.msg)
		return
	}
	var ve rules.ValidationErrors
	if errors.As(err, &ve) {
		writeValidation(w, relativeErrors(ve, prefix))
		return
	}
	s.logger.Error("api request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "", "internal error")
}

// writeValidation writes the 422 response of a failed validation.
func writeValidation(w http.ResponseWriter, errs []rules.FieldError) {
	if errs == nil {
		errs = []rules.FieldError{}
	}
	body := ErrorBody{Error: "validation failed", Errors: errs}
	if len(errs) > 0 {
		body.Field = errs[0].Field
	}
	writeJSON(w, http.StatusUnprocessableEntity, body)
}

// relativeErrors rewrites field paths that start with prefix (for
// example "rules[3]") to be relative to that object ("actions[0].ms").
// Other paths are kept. An empty prefix keeps every path.
func relativeErrors(ve rules.ValidationErrors, prefix string) []rules.FieldError {
	out := make([]rules.FieldError, 0, len(ve))
	for _, fe := range ve {
		if prefix != "" {
			switch {
			case fe.Field == prefix:
				fe.Field = ""
			case strings.HasPrefix(fe.Field, prefix+"."):
				fe.Field = fe.Field[len(prefix)+1:]
			case strings.HasPrefix(fe.Field, prefix+"["):
				fe.Field = fe.Field[len(prefix):]
			}
		}
		out = append(out, fe)
	}
	return out
}

// decodeError turns an error from rules.DecodeJSON/DecodeYAML/Parse into
// a 400 apiError naming the first offending field.
func decodeError(err error) *apiError {
	var ve rules.ValidationErrors
	if errors.As(err, &ve) && len(ve) > 0 {
		msg := ve[0].Message
		if msg == "" {
			msg = "invalid document"
		}
		return &apiError{status: http.StatusBadRequest, field: ve[0].Field, msg: msg}
	}
	return &apiError{status: http.StatusBadRequest, msg: "invalid document"}
}

// readBody reads the request body, enforcing MaxBodyBytes (413).
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.ContentLength > MaxBodyBytes {
		return nil, errStatus(http.StatusRequestEntityTooLarge, "", "request body exceeds %d bytes", MaxBodyBytes)
	}
	body := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	data, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errStatus(http.StatusRequestEntityTooLarge, "", "request body exceeds %d bytes", MaxBodyBytes)
		}
		return nil, errStatus(http.StatusBadRequest, "", "could not read request body")
	}
	return data, nil
}

// mediaType returns the lower-cased media type of a Content-Type or
// Accept entry, without parameters.
func mediaType(v string) string {
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func isYAMLType(mt string) bool {
	switch mt {
	case "application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml":
		return true
	}
	return false
}

func isJSONType(mt string) bool {
	return mt == "application/json" || mt == "application/merge-patch+json"
}

// readJSONBody reads a JSON request body. The Content-Type, when present,
// must be a JSON type (415 otherwise); an empty body is a 400.
func readJSONBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if ct := r.Header.Get("Content-Type"); ct != "" && !isJSONType(mediaType(ct)) {
		return nil, errStatus(http.StatusUnsupportedMediaType, "", "Content-Type must be application/json")
	}
	data, err := readBody(w, r)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errStatus(http.StatusBadRequest, "", "request body is empty")
	}
	return data, nil
}

// methodNotAllowed writes a JSON 405 with an Allow header.
func methodNotAllowed(w http.ResponseWriter, allow ...string) {
	w.Header().Set("Allow", strings.Join(allow, ", "))
	writeError(w, http.StatusMethodNotAllowed, "", "method not allowed")
}
