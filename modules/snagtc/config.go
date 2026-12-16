package snagtc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/zuhef/snag/pkg/client"
)

// configError reports an invalid config by its first problem. errors.As
// still reaches the full client.ValidationErrors.
type configError struct{ errs client.ValidationErrors }

func (e *configError) Error() string {
	msg := "snagtc: invalid config: " + e.errs[0].Error()
	if n := len(e.errs) - 1; n > 0 {
		msg += fmt.Sprintf(" (and %d more)", n)
	}
	return msg
}

func (e *configError) Unwrap() error { return e.errs }

// loadConfig validates doc with snag's own loader.
func loadConfig(doc []byte) (*client.Config, error) {
	cfg, err := client.LoadConfig(doc)
	if err != nil {
		var ve client.ValidationErrors
		if errors.As(err, &ve) && len(ve) > 0 {
			return nil, &configError{ve}
		}
		return nil, fmt.Errorf("snagtc: invalid config: %w", err)
	}
	return cfg, nil
}

// derivePorts returns the container ports to publish besides the API port:
// every proxy's listen port (disabled proxies included, so enabling one
// later works) and extra, sorted and without duplicates. A proxy must
// listen on a wildcard address, since Docker forwards published ports to
// the container's interface, not to its loopback.
func derivePorts(cfg *client.Config, extra []int) ([]int, error) {
	ports := slices.Clone(extra)
	for i, p := range cfg.Proxies {
		field := fmt.Sprintf("proxies[%d].listen", i)
		host, portStr, err := net.SplitHostPort(p.Listen)
		port, perr := strconv.Atoi(portStr)
		if err != nil || perr != nil {
			return nil, fmt.Errorf("snagtc: %s: must be host:port", field)
		}
		if err := checkPort(port); err != nil {
			return nil, fmt.Errorf("snagtc: %s: %w", field, err)
		}
		listen := cleanText(p.Listen, maxFieldText)
		fix := fmt.Sprintf("%q with allow_remote: true", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
		switch ip := net.ParseIP(host); {
		case ip != nil && ip.IsUnspecified():
		case isLoopbackHost(host):
			return nil, fmt.Errorf("snagtc: %s: %s is the container's own loopback and cannot be reached through a published port; use %s", field, listen, fix)
		default:
			return nil, fmt.Errorf("snagtc: %s: %s is not a wildcard address; inside a container use %s", field, listen, fix)
		}
		ports = append(ports, port)
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > MaxPublishedPorts {
		return nil, fmt.Errorf("snagtc: %d ports to publish; at most %d (each published port costs a host forwarder)", len(ports), MaxPublishedPorts)
	}
	return ports, nil
}

// checkPort accepts a container port the module may publish for a proxy.
func checkPort(p int) error {
	switch {
	case p == 0:
		return errors.New("port 0 cannot be published; choose a fixed port")
	case p < 0 || p > 65535:
		return fmt.Errorf("port %d is not in 1..65535", p)
	case p == apiPortNumber:
		return fmt.Errorf("port %d collides with the API port %d", p, apiPortNumber)
	}
	return nil
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkPermit refuses a WithClientTLS permit that snag would refuse for
// its form alone; snag checks the rest.
func checkPermit(p string) error {
	q := strconv.Quote(p)
	switch {
	case p == "":
		return fmt.Errorf("permit %s is empty", q)
	case len(p) > 253:
		return fmt.Errorf("permit %s is longer than 253 bytes", strconv.Quote(p[:64]+"..."))
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte(".-:/", c) >= 0) {
			return fmt.Errorf("permit %s may only contain letters, digits, '.', '-', ':' and '/'", strconv.Quote(cleanText(p, 160)))
		}
	}
	if p[0] == '-' {
		return fmt.Errorf("permit %s starts with '-'", q)
	}
	return nil
}

// checkAssetName enforces the naming rules of WithAsset.
func checkAssetName(name string) error {
	bad := func(why string) error {
		return fmt.Errorf("snagtc: WithAsset: name %s %s", strconv.Quote(cleanText(name, 160)), why)
	}
	if name == "" || len(name) > 128 {
		return bad("must be 1 to 128 bytes")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._-/", c) >= 0) {
			return bad("may only contain letters, digits, '.', '_', '-' and '/'")
		}
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "" {
			return bad("has an empty segment (a leading, trailing or doubled '/')")
		}
		if seg[0] == '.' {
			return bad("has a segment starting with '.' (hidden and parent components are refused)")
		}
	}
	if strings.HasSuffix(strings.ToLower(name), ".har") {
		return bad("must not end in .har")
	}
	return nil
}

// readRegular reads a regular file of at most limit bytes through a single
// descriptor. O_NONBLOCK keeps the open from blocking on a FIFO, which
// the type check then refuses.
func readRegular(path string, limit int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, nil
}
