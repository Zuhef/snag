package rules

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Bounds and defaults of the otel block.
const (
	// DefaultOTelEndpoint is endpoint when the block leaves it out: a
	// local OTLP/HTTP receiver.
	DefaultOTelEndpoint = "http://127.0.0.1:4318"
	// MaxOTelEndpointBytes bounds endpoint.
	MaxOTelEndpointBytes = 512
	// DefaultOTelServiceName is service_name when the block leaves it out.
	DefaultOTelServiceName = "snag"
	// MaxOTelServiceNameBytes bounds service_name.
	MaxOTelServiceNameBytes = 128
	// DefaultOTelBatchTimeout is batch_timeout when the block leaves it
	// out; MinOTelBatchTimeout and MaxOTelBatchTimeout bound it.
	DefaultOTelBatchTimeout = time.Second
	MinOTelBatchTimeout     = 100 * time.Millisecond
	MaxOTelBatchTimeout     = 60 * time.Second
	// DefaultOTelMaxQueueSpans is max_queue_spans when the block leaves
	// it out; MinOTelMaxQueueSpans and MaxOTelMaxQueueSpans bound it.
	DefaultOTelMaxQueueSpans = 2048
	MinOTelMaxQueueSpans     = 64
	MaxOTelMaxQueueSpans     = 16384
)

// Samplers of the otel block.
const (
	// OTelSamplerParentBased follows the sampled flag of a valid incoming
	// traceparent and samples every new root.
	OTelSamplerParentBased = "parent_based"
	// OTelSamplerAlwaysOn samples every span, so an unsampled caller's
	// trace leaves snag sampled.
	OTelSamplerAlwaysOn = "always_on"
)

// OTelConfig configures OpenTelemetry trace export over OTLP/HTTP (binary
// protobuf). The block's presence turns export on; remove it to turn
// export off.
type OTelConfig struct {
	// Endpoint is the http:// URL of the OTLP/HTTP receiver. An empty
	// path or "/" posts to /v1/traces.
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	// Sampler is OTelSamplerParentBased (default) or OTelSamplerAlwaysOn.
	Sampler string `yaml:"sampler,omitempty" json:"sampler,omitempty"`
	// Propagate rewrites traceparent on forwarded http and grpc requests
	// to name snag's span (default true).
	Propagate *bool `yaml:"propagate,omitempty" json:"propagate,omitempty"`
	// SQLCommenter continues a trace named by a trailing sqlcommenter
	// comment of a pg or mysql statement (default true).
	SQLCommenter *bool    `yaml:"sql_commenter,omitempty" json:"sql_commenter,omitempty"`
	ServiceName  string   `yaml:"service_name,omitempty" json:"service_name,omitempty"`
	BatchTimeout Duration `yaml:"batch_timeout,omitempty" json:"batch_timeout,omitempty"`
	// MaxQueueSpans bounds the spans waiting to be sent.
	MaxQueueSpans int `yaml:"max_queue_spans,omitempty" json:"max_queue_spans,omitempty"`
}

// DeepCopy returns a copy of the block that shares no memory with o.
func (o *OTelConfig) DeepCopy() *OTelConfig {
	if o == nil {
		return nil
	}
	out := *o
	out.Propagate = clonePtr(o.Propagate)
	out.SQLCommenter = clonePtr(o.SQLCommenter)
	return &out
}

// ApplyDefaults fills every field the block leaves out, so a block reads
// back the way it is written back. A nil block stays nil.
func (o *OTelConfig) ApplyDefaults() {
	if o == nil {
		return
	}
	if o.Endpoint == "" {
		o.Endpoint = DefaultOTelEndpoint
	}
	if o.Sampler == "" {
		o.Sampler = OTelSamplerParentBased
	}
	if o.Propagate == nil {
		o.Propagate = new(true)
	}
	if o.SQLCommenter == nil {
		o.SQLCommenter = new(true)
	}
	if o.ServiceName == "" {
		o.ServiceName = DefaultOTelServiceName
	}
	if o.BatchTimeout == 0 {
		o.BatchTimeout = Duration(DefaultOTelBatchTimeout)
	}
	if o.MaxQueueSpans == 0 {
		o.MaxQueueSpans = DefaultOTelMaxQueueSpans
	}
}

// propagate reads an unset propagate as its default, for configs that
// skipped ApplyDefaults.
func (o *OTelConfig) propagate() bool { return o.Propagate == nil || *o.Propagate }

// TraceSettings is the compiled otel block: what adapters need to decide
// and propagate a request's span. It is immutable.
type TraceSettings struct {
	Propagate    bool
	Sampler      string // OTelSamplerParentBased or OTelSamplerAlwaysOn
	SQLCommenter bool
}

// Trace returns the trace settings, or nil when the config has no otel
// block.
func (rs *RuleSet) Trace() *TraceSettings {
	if rs == nil {
		return nil
	}
	return rs.trace
}

func compileTrace(o *OTelConfig) *TraceSettings {
	if o == nil {
		return nil
	}
	ts := &TraceSettings{Propagate: o.propagate(), Sampler: o.Sampler, SQLCommenter: o.SQLCommenter == nil || *o.SQLCommenter}
	if ts.Sampler == "" {
		ts.Sampler = OTelSamplerParentBased
	}
	return ts
}

// validateOTel checks the otel block and the rules that conflict with it.
func validateOTel(c *Config, errs *ValidationErrors) {
	o := c.OTel
	if o == nil {
		return
	}
	ep := o.Endpoint
	if ep == "" {
		ep = DefaultOTelEndpoint
	}
	host, port, msg := checkOTelEndpoint(ep)
	if msg != "" {
		errs.add("otel.endpoint", msg)
	} else if name := ownListener(c, host, port); name != "" {
		errs.addf("otel.endpoint", "points at snag's own listener %s", name)
	}
	switch o.Sampler {
	case "", OTelSamplerParentBased, OTelSamplerAlwaysOn:
	default:
		errs.add("otel.sampler", "must be parent_based or always_on")
	}
	if len(o.ServiceName) > MaxOTelServiceNameBytes {
		errs.addf("otel.service_name", "must be 1..%d bytes", MaxOTelServiceNameBytes)
	} else if !plainText(o.ServiceName) {
		errs.add("otel.service_name", "must be valid UTF-8 without control or format characters")
	}
	// 0 is "unset" for both: ApplyDefaults turns it into the default.
	if d := o.BatchTimeout.D(); d != 0 && (d < MinOTelBatchTimeout || d > MaxOTelBatchTimeout) {
		errs.add("otel.batch_timeout", "must be 100ms..60s")
	}
	if n := o.MaxQueueSpans; n != 0 && (n < MinOTelMaxQueueSpans || n > MaxOTelMaxQueueSpans) {
		errs.addf("otel.max_queue_spans", "must be %d..%d", MinOTelMaxQueueSpans, MaxOTelMaxQueueSpans)
	}
	if !o.propagate() {
		return
	}
	// Adapters strip trigger headers from every forwarded request, which
	// would remove the traceparent snag injects. A scenario phase can set
	// a trigger too, so its overrides are checked as well.
	for i := range c.Rules {
		checkTraceTrigger(joinIndex("rules", i)+".trigger.header", c.Rules[i].Trigger.Header, errs)
	}
	for i := range c.Scenarios {
		for j := range c.Scenarios[i].Phases {
			p := &c.Scenarios[i].Phases[j]
			for _, name := range sortedKeys(p.Set) {
				if t := p.Set[name].Trigger; t != nil {
					path := joinKey(joinIndex(joinIndex("scenarios", i)+".phases", j)+".set", name)
					checkTraceTrigger(path+".trigger.header", t.Header, errs)
				}
			}
		}
	}
}

func checkTraceTrigger(path string, h *string, errs *ValidationErrors) {
	if h == nil {
		return
	}
	if l := strings.ToLower(*h); l == "traceparent" || l == "tracestate" {
		errs.addf(path, "%s is used for trace propagation while otel.propagate is on", l)
	}
}

// checkOTelEndpoint checks an endpoint URL and returns its host and port
// (80 when the URL has none), or what is wrong with it.
func checkOTelEndpoint(s string) (host string, port int, msg string) {
	if len(s) > MaxOTelEndpointBytes {
		return "", 0, fmt.Sprintf("at most %d bytes", MaxOTelEndpointBytes)
	}
	// url.Parse refuses only ASCII controls; the endpoint is shown to
	// operators, so C1 controls and bidi overrides are refused here.
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", 0, "must be printable ASCII"
		}
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Opaque != "":
		return "", 0, "must be a URL like " + DefaultOTelEndpoint
	case u.Scheme == "https":
		return "", 0, "only http:// endpoints are supported; export to a local collector that forwards over TLS"
	case u.Scheme != "http":
		return "", 0, "must be an http:// URL"
	case u.User != nil:
		return "", 0, "must not contain user information"
	case strings.ContainsAny(s, "?#"):
		return "", 0, "must not contain a query or fragment"
	}
	host, port = u.Hostname(), 80
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", 0, "port must be 1..65535"
		}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", 0, "host must not have a zone"
		}
		if ForbiddenAddr(a.Unmap()) {
			return "", 0, "address class not allowed"
		}
		return host, port, ""
	}
	if msg := checkHostName(host); msg != "" {
		return "", 0, msg
	}
	return host, port, ""
}

// checkHostName checks a host that is not an IP literal.
func checkHostName(host string) string {
	if !strings.EqualFold(host, "localhost") && !isDNSName(host) {
		return "host must be localhost, an IP address or a DNS name"
	}
	// Resolvers read 2852039166, 127.1 or 0xa9.0xfe.0xa9.0xfe as IPv4
	// addresses, which would slip past the address class check.
	if _, err := strconv.ParseUint(host[strings.LastIndexByte(host, '.')+1:], 0, 64); err == nil {
		return "numeric host must be a dotted-quad IPv4 address"
	}
	return ""
}

// ForbiddenAddr reports whether trace export may never reach a: the
// unspecified addresses, 0.0.0.0/8, link-local unicast, multicast and the
// IPv4 broadcast address. a must be unmapped first: an IPv4-mapped IPv6
// address is not recognised.
func ForbiddenAddr(a netip.Addr) bool {
	return !a.IsValid() || a.IsUnspecified() || a.Is4() && a.As4()[0] == 0 || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// Remote export destinations (--allow-remote-otel).
const (
	// MaxOTelRemote bounds the destinations an operator may allow.
	MaxOTelRemote = 8
	// DefaultOTelRemotePort is the port of a destination given without one.
	DefaultOTelRemotePort = 4318
)

// HostPort is a destination the operator allowed for remote trace export:
// a lowercase DNS name or an unmapped IP literal in canonical form, and a
// port. Build it with ParseHostPort.
type HostPort struct {
	Host string
	Port int
}

// String is host:port, with brackets around an IPv6 host.
func (h HostPort) String() string { return net.JoinHostPort(h.Host, strconv.Itoa(h.Port)) }

// ParseHostPort parses HOST[:PORT]: an IP literal (IPv6 in brackets) or a
// DNS name, and a port that defaults to DefaultOTelRemotePort. Literals in
// a forbidden class (see ForbiddenAddr) are refused.
func ParseHostPort(s string) (HostPort, error) {
	host, port := s, DefaultOTelRemotePort
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return HostPort{}, fmt.Errorf("%q: port must be 1..65535", s)
		}
		host, port = h, n
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	} else if strings.Contains(s, ":") {
		return HostPort{}, fmt.Errorf("%q: must be HOST[:PORT], with an IPv6 address in brackets", s)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return HostPort{}, fmt.Errorf("%q: host must not have a zone", s)
		}
		if a = a.Unmap(); ForbiddenAddr(a) {
			return HostPort{}, fmt.Errorf("%q: address class not allowed", s)
		}
		return HostPort{Host: a.String(), Port: port}, nil
	}
	if msg := checkHostName(host); msg != "" {
		return HostPort{}, fmt.Errorf("%q: %s", s, msg)
	}
	return HostPort{Host: strings.ToLower(host), Port: port}, nil
}

// CheckOTelRemote checks a list of allowed destinations: at most
// MaxOTelRemote, each as ParseHostPort returns it.
func CheckOTelRemote(list []HostPort) error {
	if len(list) > MaxOTelRemote {
		return fmt.Errorf("at most %d remote trace destinations", MaxOTelRemote)
	}
	for _, h := range list {
		got, err := ParseHostPort(h.String())
		if err != nil {
			return err
		}
		if got != h {
			return fmt.Errorf("remote trace destination %s is not in canonical form (%s)", h, got)
		}
	}
	return nil
}

// isDNSName reports whether s is a DNS name of letter-digit-hyphen labels.
func isDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ownListener names the listener of c bound to host:port: "api.listen" or
// a proxy name; "" when none is. IP addresses compare by value and ports
// by number; localhost is 127.0.0.1, the address the exporter dials for
// it. Wildcard binds and other names for the same address are caught when
// the exporter dials.
func ownListener(c *Config, host string, port int) string {
	ep, epErr := listenAddr(host)
	same := func(listen string) bool {
		h, p, err := net.SplitHostPort(NormalizeListen(listen))
		if err != nil {
			return false
		}
		if n, err := strconv.Atoi(p); err != nil || n != port {
			return false
		}
		if a, err := listenAddr(h); err == nil && epErr == nil {
			return a.Unmap() == ep.Unmap()
		}
		return strings.EqualFold(h, host)
	}
	api := c.API.Listen
	if api == "" {
		api = DefaultAPIListen
	}
	if same(api) {
		return "api.listen"
	}
	for i := range c.Proxies {
		if same(c.Proxies[i].Listen) {
			return c.Proxies[i].Name
		}
	}
	return ""
}

// listenAddr parses an IP literal, reading localhost as 127.0.0.1.
func listenAddr(host string) (netip.Addr, error) {
	if strings.EqualFold(host, "localhost") {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), nil
	}
	return netip.ParseAddr(host)
}
