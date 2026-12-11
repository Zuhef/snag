package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// clientFlags holds the flags of commands that talk to a running snag.
type clientFlags struct {
	api     string
	apiHost string
}

// addClientFlags registers --api and --api-host on cmd (persistent, so
// subcommands of a group inherit them).
func addClientFlags(cmd *cobra.Command, f *clientFlags) {
	cmd.PersistentFlags().StringVar(&f.api, "api", "",
		"control API address, e.g. http://127.0.0.1:8475 (default $"+client.EnvAPI+" or "+client.DefaultBaseURL+")")
	cmd.PersistentFlags().StringVar(&f.apiHost, "api-host", "",
		"Host header to send to the API, for an API reached through a port mapping (default $"+client.EnvAPIHost+")")
}

// client returns a Client for the API named by --api, or by the
// environment when the flag is not set. The Host header comes from
// --api-host, or from $SNAG_API_HOST when the flag is not set.
func (f *clientFlags) client() (*client.Client, error) {
	var opts []client.Option
	host, name, code := f.apiHost, "--api-host", codeUsage
	if host == "" {
		host, name, code = strings.TrimSpace(os.Getenv(client.EnvAPIHost)), "$"+client.EnvAPIHost, codeFailure
	}
	if host != "" {
		// A known-good base URL and token: New fails only on the Host value.
		probe, err := client.New(client.DefaultBaseURL, "x", client.WithHostHeader(host))
		if err != nil {
			return nil, withCode(code, fmt.Errorf("%s: must be 127.0.0.1:PORT, localhost:PORT or [::1]:PORT", name))
		}
		probe.Close()
		opts = append(opts, client.WithHostHeader(host))
	}
	if f.api == "" {
		c, err := client.FromEnv(opts...)
		if err != nil {
			return nil, explainClientError(err)
		}
		return c, nil
	}
	tok, err := client.TokenFromEnv()
	if err != nil {
		return nil, explainClientError(err)
	}
	return client.New(f.api, tok, opts...)
}

// explainClientError adds a hint to errors about a missing token.
func explainClientError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no API token: set %s or start \"snag up\" first: %w", client.EnvToken, err)
	}
	return err
}

// runE adapts fn into a cobra RunE: it builds the client, cancels the
// context on SIGINT/SIGTERM and closes the client afterwards. When fn does
// not return within signalGrace of the signal (it is blocked in I/O no
// context interrupts, such as writing to a pipe or FIFO nobody reads), the
// process exits anyway: see exitAfterSignal.
func (f *clientFlags) runE(fn func(ctx context.Context, cmd *cobra.Command, c *client.Client, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigs)
		defer exitAfterSignal(sigs, cancel)()
		c, err := f.client()
		if err != nil {
			return err
		}
		defer c.Close()
		return fn(ctx, cmd, c, args)
	}
}

// notifySignals relays SIGINT and SIGTERM to ch until the returned function
// is called. It is a variable so that tests can drive signals directly.
var notifySignals = func(ch chan<- os.Signal) (stop func()) {
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return func() { signal.Stop(ch) }
}

// signalGrace is how long a command may take to finish after a signal
// before exitAfterSignal ends the process.
var signalGrace = 2 * time.Second

// exitAfterSignal watches sigs until the returned function is called (when
// the command finishes). On the first signal it calls onSignal (if not
// nil); if the command then does not finish within signalGrace, it ends the
// process with 128+signal, the status a shell reports for a death by that
// signal, as a second signal does in snag up. Signals that a command
// catches must still stop it when it is blocked where no context reaches,
// such as opening or writing a FIFO or pipe whose reader never reads:
// otherwise only SIGKILL would.
func exitAfterSignal(sigs <-chan os.Signal, onSignal func()) (finished func()) {
	done := make(chan struct{})
	go func() {
		select {
		case s := <-sigs:
			if onSignal != nil {
				onSignal()
			}
			t := time.NewTimer(signalGrace)
			defer t.Stop()
			select {
			case <-done:
			case <-t.C:
				forceExit(128 + signalNumber(s))
			}
		case <-done:
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// signalNumber returns the number of s, or 0 when it has none.
func signalNumber(s os.Signal) int {
	if n, ok := s.(syscall.Signal); ok {
		return int(n)
	}
	return 0
}

// clean makes a server- or traffic-supplied string safe to print on a
// terminal: control and format characters (escape sequences, BEL, bidi
// overrides) become '?'. Newlines and tabs too, so one value stays on one
// line.
func clean(s string) string {
	ok := true
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, s)
}

// table writes aligned columns. Every cell is cleaned.
type table struct {
	tw *tabwriter.Writer
}

// newTable starts a table on w with the given header.
func newTable(w io.Writer, header ...string) *table {
	t := &table{tw: tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)}
	t.row(header...)
	return t
}

// row adds one row.
func (t *table) row(cells ...string) {
	for i, c := range cells {
		cells[i] = clean(c)
	}
	fmt.Fprintln(t.tw, strings.Join(cells, "\t"))
}

// flush writes the table out.
func (t *table) flush() error { return t.tw.Flush() }

// writeJSON writes v as indented JSON. Like the table output it is safe to
// print on a terminal: see escapeJSONControls.
func writeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(escapeJSONControls(buf.Bytes()))
	return err
}

// escapeJSONControls rewrites the control and format characters that
// encoding/json leaves raw (DEL, the C1 controls U+0080-U+009F such as the
// 8-bit CSI and OSC introducers, and format characters such as bidi
// overrides) as \uXXXX escapes, so JSON printed by the CLI cannot drive
// the terminal. b must be encoding/json output: such characters can only
// occur inside strings there, so the result is equivalent JSON. Invalid
// UTF-8 is copied unchanged. b is returned as is when nothing needs
// escaping.
func escapeJSONControls(b []byte) []byte {
	var out []byte
	last := 0
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf && c != 0x7f {
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if (r == utf8.RuneError && n == 1) || !(unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			i += n
			continue
		}
		if out == nil {
			out = make([]byte, 0, len(b)+32)
		}
		out = append(out, b[last:i]...)
		if r1, r2 := utf16.EncodeRune(r); r1 != unicode.ReplacementChar {
			out = fmt.Appendf(out, `\u%04x\u%04x`, r1, r2)
		} else {
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		i += n
		last = i
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

// readInput reads a config-sized document from path, or from stdin when
// path is "-". Documents over rules.MaxConfigBytes are refused.
func readInput(path string, stdin io.Reader) ([]byte, error) {
	var r io.Reader
	if path == "-" {
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			return nil, fmt.Errorf("%s is a directory", path)
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, rules.MaxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > rules.MaxConfigBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", displayPath(path), rules.MaxConfigBytes)
	}
	return data, nil
}

// displayPath names path in messages ("-" is stdin).
func displayPath(path string) string {
	if path == "-" {
		return "stdin"
	}
	return path
}

// isJSON reports whether data is a valid JSON object or array. Anything
// else (including flow-style YAML such as {name: x}) is treated as YAML.
func isJSON(data []byte) bool {
	s := strings.TrimLeft(string(data), " \t\r\n")
	return (strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")) && json.Valid(data)
}

// onOff renders a boolean as "on" or "off".
func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
