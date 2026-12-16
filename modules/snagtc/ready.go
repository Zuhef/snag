package snagtc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	mobyclient "github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

// ready waits from the host, without exec, until snag's API answers with
// the token and every enabled config proxy listens, then records the
// client, the endpoints and the seed in c. It never terminates c.
func (r runner) ready(ctx context.Context, c *Container, s *setup) (err error) {
	timeout := s.o.startupTimeout
	if timeout == 0 {
		timeout = DefaultStartupTimeout
	}
	begin := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tok := s.o.token // the copied-out token once read; every error is scrubbed of it
	fail := func(msg string, withLog bool) error {
		if withLog {
			msg += r.logTail(ctx, c.Container, tok)
		}
		return scrubToken(errors.New(msg), tok)
	}

	var (
		cl     *client.Client
		last   = "no answer yet"
		reread bool // the token file was read again after a 401
	)
	defer func() {
		if err != nil && cl != nil {
			cl.Close() // c keeps no client after a failure
		}
	}()
	tick := time.NewTicker(readyPoll)
	defer tick.Stop()
	for {
		st, cond, rerr := r.poll(ctx, c, s, &tok, &cl, &reread)
		switch {
		case rerr != nil:
			return fail(rerr.msg, rerr.withLog)
		case st != nil:
			return r.record(ctx, c, s, tok, cl, st)
		}
		if ctx.Err() == nil { // keep the condition from before the deadline
			last = cleanText(scrubToken(errors.New(cond), tok).Error(), maxFieldText)
		}
		select {
		case <-ctx.Done():
			return fail(fmt.Sprintf("snagtc: not ready after %ds: %s", time.Since(begin)/time.Second, last), true)
		case <-tick.C:
		}
	}
}

// readyErr ends readiness at once.
type readyErr struct {
	msg     string
	withLog bool
}

// poll makes one readiness attempt, each Docker or API call bounded by
// opTimeout. It returns the API state when snag is ready, a readyErr when
// waiting cannot help, and otherwise the condition to wait out.
func (r runner) poll(ctx context.Context, c *Container, s *setup, tok *string, cl **client.Client, reread *bool) (*client.State, string, *readyErr) {
	wait := func(format string, args ...any) (*client.State, string, *readyErr) {
		return nil, fmt.Sprintf(format, args...), nil
	}
	end := func(msg string, withLog bool) (*client.State, string, *readyErr) {
		return nil, "", &readyErr{msg, withLog}
	}

	sctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	st, err := c.Container.State(sctx)
	switch {
	case err != nil:
		return wait("inspect: %v", err)
	case st == nil:
		return wait("inspect returned no state")
	}
	if !st.Running {
		msg := fmt.Sprintf("snagtc: container exited with code %d", st.ExitCode)
		if !s.o.clientTLS && slices.ContainsFunc(s.cfg.Proxies, func(p client.ProxySpec) bool { return p.Enabled && p.TerminatesClientTLS() }) {
			msg += "; a proxy of the config terminates client TLS, which needs WithClientTLS or a local CA created on a StateDir volume by the image's user with cert init"
		}
		return end(msg, true)
	}

	if *tok == "" {
		t, cond, bad := copyToken(ctx, c.Container)
		switch {
		case bad:
			return end("snagtc: the token file in the container is invalid", true)
		case cond != "":
			return wait("%s", cond)
		}
		*tok = t
	}

	if *cl == nil {
		mctx, cancel := context.WithTimeout(ctx, opTimeout)
		defer cancel()
		port, err := c.Container.MappedPort(mctx, APIPort)
		if err != nil {
			return wait("the API port is not mapped yet: %v", err)
		}
		var opts []client.Option
		if s.o.clientTimeout > 0 {
			opts = append(opts, client.WithTimeout(s.o.clientTimeout))
		}
		if s.o.maxResponseBytes > 0 {
			opts = append(opts, client.WithMaxResponseBytes(s.o.maxResponseBytes))
		}
		opts = append(opts, client.WithHostHeader(APIHostHeader))
		if c.plan.mode != HostLoopback {
			opts = append(opts, client.WithAllowRemote())
		}
		base := "http://" + net.JoinHostPort(c.plan.dial, strconv.Itoa(int(port.Num())))
		if *cl, err = client.New(base, *tok, opts...); err != nil {
			return end("snagtc: "+err.Error(), false)
		}
	}

	actx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	state, err := (*cl).State(actx)
	var ae *client.APIError
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests:
		return end("snagtc: the API is locked out by failed token attempts (HTTP 429): clients that are not on the container's own loopback share one failed-attempt bucket, so any sibling container or local user of the Docker host can lock the test client out with wrong tokens; see the security notes", false)
	case errors.As(err, &ae) && ae.Status == http.StatusUnauthorized:
		// snag listens before it writes its token, so a token file left on a
		// StateDir volume by an earlier run may have been read; a 401 comes
		// only after the new file is written.
		if s.o.token == "" && !*reread {
			*reread = true
			if t, cond, bad := copyToken(ctx, c.Container); !bad && cond == "" && t != *tok {
				(*cl).Close()
				*cl, *tok = nil, t
				return wait("the token file changed after a 401")
			}
		}
		return end("snagtc: the API rejected the token (401)", true)
	case errors.As(err, &ae) && ae.Status == http.StatusMisdirectedRequest:
		return end("snagtc: the API refused the Host header (421); the image's API port is not 8475", true)
	case err != nil && retryable(err):
		return wait("API: %v", err)
	case err != nil:
		return end("snagtc: API: "+cleanText(scrubToken(err, *tok).Error(), maxFieldText), true)
	}

	for _, p := range s.cfg.Proxies {
		if !p.Enabled {
			continue
		}
		var status *client.ProxyStatus
		for i := range state.Proxies {
			if state.Proxies[i].Name == p.Name {
				status = &state.Proxies[i].Status
			}
		}
		switch {
		case status != nil && status.Error != "":
			msg := scrubToken(errors.New(status.Error), *tok).Error()
			return end(fmt.Sprintf("snagtc: proxy %q: %s", p.Name, cleanText(msg, maxFieldText)), true)
		case status == nil || !status.Listening:
			return wait("proxy %q is not listening yet", p.Name)
		}
	}
	return state, "", nil
}

// copyToken copies the token file out of the container. It returns the
// condition to wait out while the file cannot be read, and bad when its
// content is not a valid token.
func copyToken(ctx context.Context, ctr testcontainers.Container) (tok, cond string, bad bool) {
	cctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel() // after the stream is read
	rc, err := ctr.CopyFileFromContainer(cctx, TokenPath)
	if err != nil {
		return "", fmt.Sprintf("the token file %s is not there yet: %v", TokenPath, err), false
	}
	b, err := io.ReadAll(io.LimitReader(rc, client.MaxTokenFileBytes+1))
	rc.Close()
	if err != nil {
		return "", fmt.Sprintf("reading the token file: %v", err), false
	}
	tok = strings.TrimSpace(string(b))
	if len(b) > client.MaxTokenFileBytes || client.CheckRemoteToken(tok) != nil {
		return "", "", true
	}
	return tok, "", false
}

// retryable reports whether an API call failed in a way that the next
// attempt may not: Docker's port forwarder accepts connections before snag
// listens, then refuses, resets or closes them.
func retryable(err error) bool {
	var ne net.Error
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() ||
		// net/http's unexported error for a connection closed before the request was sent.
		strings.HasSuffix(err.Error(), "http: server closed idle connection")
}

// record stores what Run hands back: the client, the token, every
// published port and the seed.
func (r runner) record(ctx context.Context, c *Container, s *setup, tok string, cl *client.Client, st *client.State) error {
	ports := make(map[int]Endpoint, len(s.ports))
	for _, p := range s.ports {
		cctx, cancel := context.WithTimeout(ctx, opTimeout)
		mp, err := c.Container.MappedPort(cctx, strconv.Itoa(p)+"/tcp")
		cancel()
		if err != nil {
			return scrubToken(fmt.Errorf("snagtc: port %d: %s", p, cleanText(err.Error(), maxFieldText)), tok)
		}
		ports[p] = Endpoint{Host: c.plan.dial, Port: int(mp.Num())}
	}
	proxies := make(map[string]Endpoint, len(s.cfg.Proxies))
	for _, p := range s.cfg.Proxies {
		_, port, _ := net.SplitHostPort(p.Listen)
		n, _ := strconv.Atoi(port) // derivePorts checked every listen
		proxies[p.Name] = ports[n]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cl, c.token, c.apiURL = cl, func() string { return tok }, cl.BaseURL()
	c.ports, c.proxies, c.seed = ports, proxies, st.Seed
	return nil
}

// logTail returns the end of the container's log for an error: at most
// logTailRead bytes are read, the last logTailKeep are kept, cleaned line
// by line and scrubbed of tok. It returns "" when there is nothing to show.
func (r runner) logTail(ctx context.Context, ctr testcontainers.Container, tok string) string {
	if ctr == nil || r.logs == nil {
		return ""
	}
	// The readiness deadline may have passed already.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
	defer cancel()
	rc, err := r.logs(lctx, ctr.GetContainerID(), "100")
	if err != nil {
		return ""
	}
	defer rc.Close()
	// A cut frame or a stream error still leaves the frames before it.
	// Known limit: a container created with a TTY has no frames and shows no log.
	text, _ := readLog(rc)
	text = scrubPartial(text, tok)
	text = text[max(0, len(text)-logTailKeep):]
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = cleanText(strings.TrimSuffix(l, "\r"), len(l))
	}
	text = strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if text == "" {
		return ""
	}
	return "\n--- container log (last 2 KiB) ---\n" + text
}

// readLog demultiplexes a Docker log stream (stdout and stderr frames, each
// behind an 8-byte header) into one text, reading at most logTailRead
// bytes. A frame cut by that bound, or declaring more than is left of it,
// ends the text without error and is left out whole, so a header cannot
// make it allocate more than it read. The error is that of the stream, an
// error frame from the daemon, or a header that is not a frame header.
func readLog(r io.Reader) (string, error) {
	var (
		out  bytes.Buffer
		h    [8]byte
		left = int64(logTailRead)
	)
	for left >= int64(len(h)) {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return out.String(), nil
			}
			return out.String(), err
		}
		left -= int64(len(h))
		if h[0] > 3 || h[1]|h[2]|h[3] != 0 {
			return out.String(), fmt.Errorf("unrecognized stream %d in the log header (a container created with a TTY has an unframed log)", h[0])
		}
		size := int64(binary.BigEndian.Uint32(h[4:]))
		if size > left {
			break
		}
		kept := out.Len()
		n, err := io.CopyN(&out, r, size)
		left -= n
		if err != nil {
			out.Truncate(kept)
			if errors.Is(err, io.EOF) {
				break
			}
			return out.String(), err
		}
		if h[0] == 3 { // the daemon's own error
			msg := out.String()[kept:]
			out.Truncate(kept)
			return out.String(), errors.New("error from the daemon in the log: " + msg)
		}
	}
	return out.String(), nil
}

// scrubPartial replaces tok in s, and also a piece of it of at least
// minTokenPiece bytes cut off at either end of s. Shorter pieces match
// ordinary text too often, and the rest of a token of at least
// client.MinRemoteTokenBytes still cannot be guessed.
func scrubPartial(s, tok string) string {
	const minTokenPiece = 8
	if tok == "" {
		return s
	}
	s = strings.ReplaceAll(s, tok, "[token]")
	for n := len(tok) - 1; n >= minTokenPiece; n-- {
		if strings.HasSuffix(s, tok[:n]) {
			s = s[:len(s)-n] + "[token]"
			break
		}
	}
	for n := len(tok) - 1; n >= minTokenPiece; n-- {
		if strings.HasPrefix(s, tok[len(tok)-n:]) {
			s = "[token]" + s[n:]
			break
		}
	}
	return s
}

// containerLogs reads the last tail log lines of a container ("all" for
// the whole log) through the Docker client of a new provider, which is
// closed with the stream.
func containerLogs(ctx context.Context, id, tail string) (io.ReadCloser, error) {
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		return nil, err
	}
	rc, err := p.Client().ContainerLogs(ctx, id, mobyclient.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Tail: tail})
	if err != nil {
		p.Close()
		return nil, err
	}
	return closeBoth{rc, p}, nil
}

type closeBoth struct {
	io.ReadCloser
	also io.Closer
}

func (c closeBoth) Close() error {
	err := c.ReadCloser.Close()
	c.also.Close()
	return err
}
