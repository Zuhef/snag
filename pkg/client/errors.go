package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// maxErrorBodyBytes bounds how much of an error response is read.
const maxErrorBodyBytes = 64 << 10

// maxErrorMessageLen bounds a message taken from a non-JSON error body.
const maxErrorMessageLen = 256

// maxErrorFieldLen bounds each text field of a JSON error body.
const maxErrorFieldLen = 1024

// ErrInvalidName is returned (wrapped) when a proxy or rule name cannot
// be a valid name ([a-z0-9][a-z0-9-]{0,62}). No request is sent.
var ErrInvalidName = errors.New("invalid name")

// APIError is an error response of the control API. Use errors.As to get
// it from any method's error, or the IsNotFound, IsConflict and
// IsValidation helpers.
type APIError struct {
	// Status is the HTTP status code.
	Status int
	// Message is the server's error message.
	Message string
	// Field is the offending field path, when there is one. For a 422 it
	// is the field of the first entry of Errors.
	Field string
	// Errors lists every validation problem of a 422 response.
	Errors []FieldError
	// RetryAfter is the server's Retry-After hint (429), or zero.
	RetryAfter time.Duration
}

// Error formats the status, message, field and validation problems.
func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "snag api: %d", e.Status)
	if e.Message != "" {
		b.WriteString(" ")
		b.WriteString(e.Message)
	}
	if len(e.Errors) > 0 {
		for i, fe := range e.Errors {
			if i == 0 {
				b.WriteString(": ")
			} else {
				b.WriteString("; ")
			}
			if fe.Field != "" {
				b.WriteString(fe.Field)
				b.WriteString(": ")
			}
			b.WriteString(fe.Message)
		}
	} else if e.Field != "" {
		b.WriteString(" (field ")
		b.WriteString(e.Field)
		b.WriteString(")")
	}
	return b.String()
}

// IsNotFound reports whether err is an APIError with status 404.
func IsNotFound(err error) bool { return hasStatus(err, http.StatusNotFound) }

// IsConflict reports whether err is an APIError with status 409 (for
// example a duplicate name, or a listener that could not be bound).
func IsConflict(err error) bool { return hasStatus(err, http.StatusConflict) }

// IsValidation reports whether err is an APIError with status 422. Its
// Errors field lists every problem.
func IsValidation(err error) bool { return hasStatus(err, http.StatusUnprocessableEntity) }

// IsUnauthorized reports whether err is an APIError with status 401 (a
// missing or wrong token).
func IsUnauthorized(err error) bool { return hasStatus(err, http.StatusUnauthorized) }

func hasStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// errorBody is the JSON shape of every API error response.
type errorBody struct {
	Error  string       `json:"error"`
	Field  string       `json:"field"`
	Errors []FieldError `json:"errors"`
}

// newAPIError builds an APIError from a non-2xx response. It reads at most
// maxErrorBodyBytes of the body; the caller closes it.
func newAPIError(resp *http.Response) *APIError {
	ae := &APIError{Status: resp.StatusCode}
	if v := resp.Header.Get("Retry-After"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			ae.RetryAfter = time.Duration(n) * time.Second
		}
	}
	var data []byte
	if resp.Body != nil {
		data, _ = io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	}
	var eb errorBody
	if len(data) > 0 && json.Unmarshal(data, &eb) == nil && eb.Error != "" {
		// Messages may quote request input (field names, values): keep
		// them printable so they cannot inject terminal escapes.
		ae.Message = cleanText(eb.Error, maxErrorFieldLen)
		ae.Field = cleanText(eb.Field, maxErrorFieldLen)
		for _, fe := range eb.Errors {
			fe.Field = cleanText(fe.Field, maxErrorFieldLen)
			fe.Message = cleanText(fe.Message, maxErrorFieldLen)
			ae.Errors = append(ae.Errors, fe)
		}
		return ae
	}
	ae.Message = cleanText(string(data), maxErrorMessageLen)
	if ae.Message == "" {
		ae.Message = strings.ToLower(http.StatusText(resp.StatusCode))
	}
	return ae
}

// cleanText keeps a printable, single-line excerpt of server text of at
// most about max bytes: line breaks and tabs become spaces, and other
// control and format characters (escape sequences, bidi overrides) are
// dropped.
func cleanText(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsPrint(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}
