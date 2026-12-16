// Package client is the Go client of snag's control API: the REST API
// under /v1, the /v1/events WebSocket stream and /metrics. The snag CLI and
// TUI use it, and so can integration tests that inject faults.
//
// # Connecting
//
// New takes the API base URL and token; FromEnv reads them from SNAG_API
// (default http://127.0.0.1:8475) and SNAG_TOKEN, falling back to the token
// file snag up writes (DefaultTokenPath). By default only plain http to a
// loopback address is accepted, since the API listens on loopback and the
// token must not cross the network; WithAllowRemote lifts that. A
// "localhost" base URL connects to 127.0.0.1, the address snag binds for
// that name, never to ::1. Through a port mapping, WithHostHeader (or
// SNAG_API_HOST with FromEnv) sends the API's own address as the Host
// header, which the API checks. The client
// ignores proxy environment variables, never follows redirects, bounds
// every call with a timeout and every response body with a size limit, and
// never includes the token in logs, errors or its String form.
//
// # Errors
//
// Every non-2xx response is an *APIError carrying the HTTP status, the
// server's message, the offending field and, for 422 validation failures,
// every problem. IsNotFound, IsConflict, IsValidation and IsUnauthorized
// test for the common cases:
//
//	_, err := c.AddRule(ctx, rule)
//	var ae *client.APIError
//	if errors.As(err, &ae) && client.IsValidation(err) {
//		for _, fe := range ae.Errors {
//			fmt.Println(fe.Field, fe.Message)
//		}
//	}
//
// # Types
//
// Configuration, event and statistics types are aliases of the types the
// server itself decodes (Rule, ProxySpec, Config, Action, Event,
// Snapshot...), so requests match the wire format by construction and code
// outside this module can build them. Rule and ProxySpec literals must set
// Enabled explicitly: its zero value means disabled.
//
// # Event stream
//
// Events opens the WebSocket stream and returns a *Stream whose Frames
// channel yields state, stats, event and dropped frames until the stream is
// closed (Close, or cancellation of its context) or the connection ends
// (Err says why; ErrServerClosed means the server shut down). Streams do
// not reconnect by themselves. The filter given to Events is applied by
// the server from the start of the stream; SetFilter changes it later
// without a gap (see its documentation).
//
//	s, err := c.Events(ctx, client.Filter{Proxy: "pg-main", Kind: client.KindFault})
//	if err != nil {
//		return err
//	}
//	defer s.Close()
//	for f := range s.Frames() {
//		if f.Type == client.FrameEvent {
//			fmt.Println(f.Event.Rule, f.Event.Action)
//		}
//	}
//	return s.Err()
//
// # Proxies that terminate client TLS
//
// An http, grpc or redis proxy whose TLS.Client is ClientTLSTerminate, a
// pg proxy whose PG.ClientTLS is ClientTLSTerminate, or a mysql proxy
// whose MySQL.ClientTLS is ClientTLSTerminate, presents its
// clients a certificate for TLS.CertNames, issued by snag's local CA: a
// persistent one the user creates once with snag cert init (snag never
// creates one by itself), or an in-memory one for a single process when
// snag up or snag run is started with --ephemeral-ca. Without a CA, or
// with a name the CA does not permit, AddProxy fails with a conflict that
// says so. ProxyStatus.TLS describes the certificate and Event.TLS the
// client's session.
//
// CA returns the root certificate (GET /v1/ca) and CertPool turns it into
// the pool a client trusts. A test against "snag run --ephemeral-ca --
// go test ./..." or any running instance:
//
//	c, err := client.FromEnv()
//	if err != nil {
//		return err
//	}
//	p, err := c.AddProxy(ctx, client.ProxySpec{Name: "api", Protocol: client.ProtocolHTTP,
//		Listen: "127.0.0.1:0", Upstream: "127.0.0.1:8000", Enabled: true,
//		TLS: &client.TLSSpec{Client: client.ClientTLSTerminate, CertNames: []string{"127.0.0.1"}}})
//	if err != nil {
//		return err
//	}
//	ca, err := c.CA(ctx)
//	if err != nil {
//		return err
//	}
//	roots, err := ca.CertPool() // or ca.CertPoolExpect(fingerprint) to pin the instance
//	if err != nil {
//		return err
//	}
//	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
//	resp, err := hc.Get("https://" + p.Status.Addr + "/")
//
// The root crosses the control API in plain HTTP; CertPoolExpect guards
// against talking to the wrong instance, not against an attacker on the
// path to a remote API, who can already read the token.
//
// Under snag run, SNAG_CA_CERT also names a file holding the root: with
// --ephemeral-ca always (a temporary file removed when the run ends),
// otherwise when the run's config file has a proxy that terminates client
// TLS (tls.client: terminate, pg.client_tls: terminate or
// mysql.client_tls: terminate; a disabled one is enough), and it is
// empty when neither applies. Without
// --ephemeral-ca the root is snag/ca/root.pem under $XDG_STATE_HOME (or
// ~/.local/state):
//
//	pem, err := os.ReadFile(os.Getenv("SNAG_CA_CERT"))
//	if err != nil {
//		return err
//	}
//	roots := x509.NewCertPool()
//	if !roots.AppendCertsFromPEM(pem) {
//		return errors.New("no certificate in SNAG_CA_CERT")
//	}
//
// # Tests
//
// WithFault, AddFault and MustFault add a rule for the duration of a test
// and remove it afterwards.
package client
