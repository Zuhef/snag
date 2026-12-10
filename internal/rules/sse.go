package rules

import (
	"math"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Event-stream (SSE) action kinds. They run in the request phase on http
// proxies and act on the events of a text/event-stream response.
const (
	KindSSETruncate   ActionKind = "sse_truncate"
	KindSSEDisconnect ActionKind = "sse_disconnect"
	KindSSEDelay      ActionKind = "sse_delay"
	KindSSEDrop       ActionKind = "sse_drop"
	KindSSEDuplicate  ActionKind = "sse_duplicate"
	KindSSEStripDone  ActionKind = "sse_strip_done"
	KindSSEError      ActionKind = "sse_error"
)

// SSEEnd is how snag ends an event stream it cuts.
type SSEEnd string

// Stream ends. Clean finishes the response normally (a chunked response
// gets its terminating chunk); abort closes the connection without it.
const (
	SSEEndClean SSEEnd = "clean"
	SSEEndAbort SSEEnd = "abort"
)

// Stream-end markers that sse_strip_done can remove.
const (
	// SSEMarkerDone is an event whose only data line is "[DONE]".
	SSEMarkerDone = "done"
	// SSEMarkerMessageStop is an event named message_stop.
	SSEMarkerMessageStop = "message_stop"
	// SSEMarkerResponseCompleted is an event named response.completed.
	SSEMarkerResponseCompleted = "response.completed"
)

// sse_error providers.
const (
	SSEProviderAnthropic       = "anthropic"
	SSEProviderOpenAI          = "openai"
	SSEProviderOpenAIResponses = "openai-responses"
)

// Limits of the event-stream actions.
const (
	// MaxSSEAfterEvents bounds after_events.
	MaxSSEAfterEvents = 1_000_000
	// MaxSSEErrorMessage bounds sse_error.message in bytes.
	MaxSSEErrorMessage = 4096
)

// Defaults of sse_error.
const (
	// SSEDefaultOpenAIMessage is the message of the OpenAI providers when
	// none is set.
	SSEDefaultOpenAIMessage = "The server had an error while processing your request (simulated by snag)."
	sseDefaultAnthropicType = "overloaded_error"
	sseDefaultAnthropicMsg  = "Overloaded"
	sseDefaultOpenAIType    = "server_error"
	sseDefaultResponsesCode = "server_error"
)

// SSEAnthropicErrorTypes are the error types the anthropic provider of
// sse_error accepts.
var SSEAnthropicErrorTypes = []string{
	"invalid_request_error", "authentication_error", "billing_error", "permission_error",
	"not_found_error", "conflict_error", "request_too_large", "rate_limit_error",
	"api_error", "timeout_error", "overloaded_error",
}

// SSETruncateAction ends the stream after AfterEvents data events.
// AfterEvents is required (0 ends it before the first event); End
// defaults to abort.
type SSETruncateAction struct {
	AfterEvents *int   `yaml:"after_events" json:"after_events"`
	End         SSEEnd `yaml:"end,omitempty" json:"end,omitempty"`
}

// SSEDisconnectAction ends the stream AfterMS after the response headers
// arrived, at an event boundary. End defaults to abort.
type SSEDisconnectAction struct {
	AfterMS int    `yaml:"after_ms" json:"after_ms"`
	End     SSEEnd `yaml:"end,omitempty" json:"end,omitempty"`
}

// SSEDelayAction holds back the first data event by FirstMS and every
// later one by EachMS, plus a JitterMS draw from Dist.
type SSEDelayAction struct {
	FirstMS  int          `yaml:"first_ms,omitempty" json:"first_ms,omitempty"`
	EachMS   int          `yaml:"each_ms,omitempty" json:"each_ms,omitempty"`
	JitterMS int          `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
	Dist     Distribution `yaml:"dist,omitempty" json:"dist,omitempty"`
}

// SSEDropAction drops data events: Percent of them, or every EveryNth.
// Exactly one is set.
type SSEDropAction struct {
	Percent  *float64 `yaml:"percent,omitempty" json:"percent,omitempty"`
	EveryNth *int64   `yaml:"every_nth,omitempty" json:"every_nth,omitempty"`
}

// SSEDuplicateAction sends data events twice: Percent of them, or every
// EveryNth. Exactly one is set.
type SSEDuplicateAction struct {
	Percent  *float64 `yaml:"percent,omitempty" json:"percent,omitempty"`
	EveryNth *int64   `yaml:"every_nth,omitempty" json:"every_nth,omitempty"`
}

// SSEStripDoneAction removes stream-end markers (SSEMarkerDone,
// SSEMarkerMessageStop, SSEMarkerResponseCompleted). Absent Markers means
// done and message_stop; an empty list is invalid.
type SSEStripDoneAction struct {
	Markers []string `yaml:"markers,omitempty" json:"markers,omitzero"`
}

// SSEErrorAction injects a provider's in-stream error event after
// AfterEvents data events, then ends the stream (End defaults to clean).
// Type, Code and Message override the provider's defaults; which of them
// a provider takes is fixed (anthropic: type, message; openai: type, code,
// message; openai-responses: code, message).
type SSEErrorAction struct {
	Provider    string `yaml:"provider" json:"provider"`
	AfterEvents int    `yaml:"after_events,omitempty" json:"after_events,omitempty"`
	End         SSEEnd `yaml:"end,omitempty" json:"end,omitempty"`
	Type        string `yaml:"type,omitempty" json:"type,omitempty"`
	Code        string `yaml:"code,omitempty" json:"code,omitempty"`
	Message     string `yaml:"message,omitempty" json:"message,omitempty"`
}

// ApplyDefaults fills the provider's defaults for Type, Code and Message
// and End clean. Code stays empty for openai (it is sent as null).
func (e *SSEErrorAction) ApplyDefaults() {
	if e.End == "" {
		e.End = SSEEndClean
	}
	switch e.Provider {
	case SSEProviderAnthropic:
		if e.Type == "" {
			e.Type = sseDefaultAnthropicType
		}
		if e.Message == "" {
			e.Message = sseDefaultAnthropicMsg
		}
	case SSEProviderOpenAI:
		if e.Type == "" {
			e.Type = sseDefaultOpenAIType
		}
		if e.Message == "" {
			e.Message = SSEDefaultOpenAIMessage
		}
	case SSEProviderOpenAIResponses:
		if e.Code == "" {
			e.Code = sseDefaultResponsesCode
		}
		if e.Message == "" {
			e.Message = SSEDefaultOpenAIMessage
		}
	}
}

// sseErrorTokenRe is the charset of sse_error.type and code.
var sseErrorTokenRe = regexp.MustCompile(`^[a-z0-9_.-]{1,47}$`)

func checkSSEEnd(errs *ValidationErrors, path string, e SSEEnd) {
	switch e {
	case "", SSEEndClean, SSEEndAbort:
	default:
		errs.addf(path, "must be abort or clean (got %q)", truncateQuoted(string(e)))
	}
}

// checkSSESelect validates the exactly-one-of percent/every_nth pair of
// sse_drop and sse_duplicate.
func checkSSESelect(errs *ValidationErrors, path string, pct *float64, nth *int64) {
	switch {
	case (pct == nil) == (nth == nil):
		errs.add(path, "set exactly one of percent and every_nth")
	case pct != nil:
		if p := *pct; math.IsNaN(p) || p < 0 || p > 100 {
			errs.add(path+".percent", "must be 0..100")
		}
	default:
		if n := *nth; n < 1 || n > maxCount {
			errs.add(path+".every_nth", "must be 1..2^53")
		}
	}
}

// validateSSEAction checks the parameters of an event-stream action. It
// reports whether a is one.
func validateSSEAction(path string, a *Action, errs *ValidationErrors) bool {
	switch {
	case a.SSETruncate != nil:
		p := a.SSETruncate
		if p.AfterEvents == nil {
			errs.addf(path+".after_events", "required (0..%d)", MaxSSEAfterEvents)
		} else {
			checkRangeInt(errs, path+".after_events", int64(*p.AfterEvents), 0, MaxSSEAfterEvents)
		}
		checkSSEEnd(errs, path+".end", p.End)
	case a.SSEDisconnect != nil:
		checkRangeInt(errs, path+".after_ms", int64(a.SSEDisconnect.AfterMS), 1, maxMS)
		checkSSEEnd(errs, path+".end", a.SSEDisconnect.End)
	case a.SSEDelay != nil:
		p := a.SSEDelay
		checkRangeInt(errs, path+".first_ms", int64(p.FirstMS), 0, maxMS)
		checkRangeInt(errs, path+".each_ms", int64(p.EachMS), 0, maxMS)
		checkRangeInt(errs, path+".jitter_ms", int64(p.JitterMS), 0, maxMS)
		checkDist(errs, path+".dist", p.Dist)
		if p.FirstMS <= 0 && p.EachMS <= 0 {
			errs.add(path, "set first_ms or each_ms (first_ms + each_ms must be > 0)")
		}
	case a.SSEDrop != nil:
		checkSSESelect(errs, path, a.SSEDrop.Percent, a.SSEDrop.EveryNth)
	case a.SSEDuplicate != nil:
		checkSSESelect(errs, path, a.SSEDuplicate.Percent, a.SSEDuplicate.EveryNth)
	case a.SSEStripDone != nil:
		m := a.SSEStripDone.Markers
		if m != nil && len(m) == 0 {
			errs.add(path+".markers", "must not be empty (omit it for done and message_stop)")
		}
		seen := map[string]bool{}
		for i, k := range m {
			switch k {
			case SSEMarkerDone, SSEMarkerMessageStop, SSEMarkerResponseCompleted:
			default:
				errs.addf(joinIndex(path+".markers", i), "must be done, message_stop or response.completed (got %q)", truncateQuoted(k))
				continue
			}
			if seen[k] {
				errs.addf(joinIndex(path+".markers", i), "duplicate marker %q", k)
			}
			seen[k] = true
		}
	case a.SSEError != nil:
		validateSSEError(path, a.SSEError, errs)
	default:
		return false
	}
	return true
}

func validateSSEError(path string, p *SSEErrorAction, errs *ValidationErrors) {
	checkRangeInt(errs, path+".after_events", int64(p.AfterEvents), 0, MaxSSEAfterEvents)
	checkSSEEnd(errs, path+".end", p.End)
	if len(p.Message) > MaxSSEErrorMessage || !utf8.ValidString(p.Message) {
		errs.addf(path+".message", "must be valid UTF-8 of at most %d bytes", MaxSSEErrorMessage)
	}
	token := func(field, v string) {
		if v != "" && !sseErrorTokenRe.MatchString(v) {
			errs.add(path+"."+field, "must be 1..47 characters of [a-z0-9_.-]")
		}
	}
	notFor := func(field string) {
		errs.addf(path+"."+field, "not used by provider %s", p.Provider)
	}
	switch p.Provider {
	case SSEProviderAnthropic:
		if p.Type != "" && !contains(SSEAnthropicErrorTypes, p.Type) {
			errs.addf(path+".type", "must be one of %s (got %q)", strings.Join(SSEAnthropicErrorTypes, ", "), truncateQuoted(p.Type))
		}
		if p.Code != "" {
			notFor("code")
		}
	case SSEProviderOpenAI:
		token("type", p.Type)
		token("code", p.Code)
	case SSEProviderOpenAIResponses:
		if p.Type != "" {
			notFor("type")
		}
		token("code", p.Code)
	case "":
		errs.add(path+".provider", "required (anthropic, openai or openai-responses)")
	default:
		errs.addf(path+".provider", "must be anthropic, openai or openai-responses (got %q)", truncateQuoted(p.Provider))
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// expandSSE fills the defaults of a compiled event-stream action (a is
// already a private copy).
func expandSSE(a *Action) {
	switch {
	case a.SSETruncate != nil:
		if a.SSETruncate.End == "" {
			a.SSETruncate.End = SSEEndAbort
		}
	case a.SSEDisconnect != nil:
		if a.SSEDisconnect.End == "" {
			a.SSEDisconnect.End = SSEEndAbort
		}
	case a.SSEDelay != nil:
		if a.SSEDelay.Dist == "" {
			a.SSEDelay.Dist = DistUniform
		}
	case a.SSEStripDone != nil:
		if a.SSEStripDone.Markers == nil {
			a.SSEStripDone.Markers = []string{SSEMarkerDone, SSEMarkerMessageStop}
		}
	case a.SSEError != nil:
		a.SSEError.ApplyDefaults()
	}
}

// IsSSE reports whether k is an event-stream action kind.
func (k ActionKind) IsSSE() bool {
	switch k {
	case KindSSETruncate, KindSSEDisconnect, KindSSEDelay, KindSSEDrop, KindSSEDuplicate,
		KindSSEStripDone, KindSSEError:
		return true
	}
	return false
}

// deepCopySSE copies the event-stream parameters of a into out.
func deepCopySSE(a Action, out *Action) {
	if p := a.SSETruncate; p != nil {
		c := *p
		c.AfterEvents = clonePtr(p.AfterEvents)
		out.SSETruncate = &c
	}
	out.SSEDisconnect = clonePtr(a.SSEDisconnect)
	out.SSEDelay = clonePtr(a.SSEDelay)
	if p := a.SSEDrop; p != nil {
		out.SSEDrop = &SSEDropAction{Percent: clonePtr(p.Percent), EveryNth: clonePtr(p.EveryNth)}
	}
	if p := a.SSEDuplicate; p != nil {
		out.SSEDuplicate = &SSEDuplicateAction{Percent: clonePtr(p.Percent), EveryNth: clonePtr(p.EveryNth)}
	}
	if p := a.SSEStripDone; p != nil {
		c := SSEStripDoneAction{}
		if p.Markers != nil {
			c.Markers = append(make([]string, 0, len(p.Markers)), p.Markers...)
		}
		out.SSEStripDone = &c
	}
	out.SSEError = clonePtr(a.SSEError)
}

// keepEmptyField reports whether an explicitly empty collection in field
// k of struct type t is kept rather than decoded as absent: an empty
// sse_strip_done.markers list strips nothing, which is never what was
// meant, so it reaches validation and is rejected there.
func keepEmptyField(t reflect.Type, k string) bool {
	return t == reflect.TypeFor[SSEStripDoneAction]() && k == "markers"
}
