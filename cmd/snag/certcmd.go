package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zuhef/snag/internal/fsutil"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/pkg/client"
)

// certHelp is the first line of "snag cert --help".
const certHelp = "snag never installs or removes certificates in trust stores; these commands only manage files under your state directory and print instructions."

// certExitCodes states the exit codes of every snag cert command.
const certExitCodes = "Exit status: 0 on success, 1 on failure, 2 for a usage error."

// trustNext is the first line of the trust instructions.
const trustNext = `snag does not install this certificate anywhere. Trust it per application (recommended) or system-wide: see "snag cert export --help" and the README section Trusting the local CA.`

// trustSteps tells how to trust the root certificate, starting from a copy
// made with snag cert export.
const trustSteps = `Per application (no other program changes), with a copy of the root certificate:
  snag cert export -o snag-ca.pem
  curl --cacert snag-ca.pem https://localhost:8443/
  NODE_EXTRA_CA_CERTS=snag-ca.pem node app.js
  REQUESTS_CA_BUNDLE=snag-ca.pem python app.py     (Python requests)
  SSL_CERT_FILE=snag-ca.pem ...                     (OpenSSL-based tools, and Go programs on Linux;
                                                     it replaces their default CA bundle file)
  psql "host=localhost port=5433 sslmode=verify-full sslrootcert=snag-ca.pem"   (libpq)
  mysql --host=localhost --protocol=TCP --port=13306 --ssl-mode=VERIFY_IDENTITY --ssl-ca=snag-ca.pem
  keytool -importcert -noprompt -alias snag-ca -file snag-ca.pem -keystore snag-truststore.p12 -storepass changeit
  java -Djavax.net.ssl.trustStore=snag-truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit ...
  grpc-go: credentials.NewClientTLSFromFile("snag-ca.pem", "")
System-wide (run these yourself, snag never does; Debian/Ubuntu and Fedora/RHEL
reach every user, macOS and Windows your user, Firefox that profile; programs with
their own store, such as Node and Python requests, still need the setting above):
  Debian/Ubuntu: sudo cp snag-ca.pem /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates
  Fedora/RHEL:   sudo trust anchor snag-ca.pem
  macOS:         security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db snag-ca.pem
  Windows:       certutil -user -addstore Root snag-ca.pem
  Firefox:       Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import
`

// untrustSteps tells how to undo trustSteps for the root named cn, which
// is empty when its name is unknown.
func untrustSteps(cn string) string {
	byName := `  macOS:         security delete-certificate -t -c "` + cn + `" ~/Library/Keychains/login.keychain-db
  Windows:       certutil -user -delstore Root "` + cn + `"
  Firefox:       Settings > Privacy & Security > Certificates > View Certificates > Authorities: delete "` + cn + `"
`
	if cn == "" {
		byName = `  macOS, Windows, Firefox: the root's name could not be read here; delete the root whose name
                 starts with "snag local CA" from the login keychain, the Root store or Firefox's Authorities
`
	}
	return `Remove the root from everywhere you trusted it:
  Debian/Ubuntu: sudo rm /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates --fresh
  Fedora/RHEL:   sudo trust anchor --remove snag-ca.pem   (reads your copy of the root: keep it until then)
` + byName + `  Per application, last: delete your copies (snag-ca.pem, snag-truststore.p12) and unset
  NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE and SSL_CERT_FILE where they point at them.
`
}

// keyWarning is printed with the trust instructions.
func keyWarning(dir string) string {
	return "Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root. Do not sync or back up " + clean(dir) + ".\n"
}

// rotateNote and removeNote say what running snag instances do after
// init --force and rm.
const (
	rotateNote = "running snag instances switch to the new CA at each proxy's next handshake (checked at most once a minute); proxies whose names it no longer permits keep their current certificate (at most 7 days) and report the problem in status.\n"
	removeNote = "running snag instances stop issuing certificates at each proxy's next handshake (checked at most once a minute); certificates already issued stay valid for at most 7 days; restart snag to stop serving them now.\n"
)

// caFlags names the flags a command takes CA settings under, so that the
// flag-free errors of localca read in that command's terms. An empty
// validFor means the command has no lifetime flag.
type caFlags struct{ permit, allowRealNames, validFor string }

// certCAFlags are the flags of snag cert init and ensure.
var certCAFlags = caFlags{permit: "--permit", allowRealNames: "--allow-real-names", validFor: "--valid-for"}

// explain restates a refused permit or lifetime with the flags of f; other
// errors are returned as they are.
func (f caFlags) explain(err error) error {
	var pe *localca.PermitError
	switch {
	case errors.As(err, &pe):
		s := f.permit
		if pe.Permit != "" {
			s += fmt.Sprintf(" %q", pe.Permit)
		}
		s += ": " + pe.Reason
		if pe.NeedsRealNames {
			s += ". Pass " + f.allowRealNames + " to accept the risk."
		}
		return errors.New(s)
	case f.validFor != "" && errors.Is(err, localca.ErrValidFor):
		return fmt.Errorf("%s: %w", f.validFor, localca.ErrValidFor)
	}
	return err
}

// parseSHA256 normalizes a SHA-256 fingerprint given as 64 hex digits,
// optionally in colon-separated pairs, to lower-case hex.
func parseSHA256(s string) (string, error) {
	h := strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return "", fmt.Errorf("--expect-sha256: want 64 hex digits (colons between pairs allowed), got %q", s)
	}
	return h, nil
}

// stdinIsTerminal reports whether r is a terminal; tests replace it.
// Known limit: a character device other than the null device (a serial
// line, say) counts as one, and on Windows, where the null device cannot
// be told apart from the console reliably, so does the null device; rm
// then reads end of input and removes nothing.
var stdinIsTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}

// newCertCmd builds "snag cert" and its subcommands.
func newCertCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "Manage the local CA that signs the certificates of proxies terminating client TLS",
		Long: certHelp + `

The local CA is a root certificate, which programs trust, and an issuing
intermediate whose key signs short-lived certificates for proxies that
terminate client TLS. It can sign only localhost and its subdomains, the
loopback addresses and the names given with --permit when it is created.
It lives in $XDG_STATE_HOME/snag/ca (default ~/.local/state/snag/ca):
root.pem, ca.pem and ca-key.pem, the directory 0700 and the files 0600.
Only snag cert init and snag cert ensure create it.

` + certExitCodes,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newCertInitCmd(), newCertEnsureCmd(), newCertExportCmd(), newCertStatusCmd(), newCertRmCmd())
	return cmd
}

// certCreateFlags are the flags init and ensure share.
type certCreateFlags struct {
	permit         []string
	allowRealNames bool
	validFor       time.Duration
}

func (c *certCreateFlags) add(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringArrayVar(&c.permit, "permit", nil, "also permit this DNS domain (with its subdomains) or IP range (repeatable, at most 32)")
	f.BoolVar(&c.allowRealNames, "allow-real-names", false, "accept permits that real hosts use (anything but localhost, test, example, invalid and loopback addresses)")
	f.DurationVar(&c.validFor, "valid-for", 8760*time.Hour, "CA lifetime, 24h to 43800h")
}

// permitHelp explains --permit for init and ensure.
const permitHelp = `
--permit adds a DNS domain (it covers its subdomains) or an IP range (a
bare address is one host) to localhost, 127.0.0.0/8 and ::1/128. The
special-use names localhost, test, example and invalid and loopback ranges
are accepted as they are; any other name (local, home.arpa, example.com,
10.0.0.0/8...) is refused without --allow-real-names, because a leaked
ca-key.pem could then impersonate real hosts, and is printed as a warning
with it. A single label other than those, local and alt (dev, com,
internal...) is refused even with --allow-real-names.
`

// newCertInitCmd builds "snag cert init".
func newCertInitCmd() *cobra.Command {
	var c certCreateFlags
	var force bool
	cmd := &cobra.Command{
		Use:   "init [--permit NAME]... [--allow-real-names] [--valid-for 8760h] [--force]",
		Short: "Create the local CA and print how to trust it",
		Long: `Create the local CA and print its root path, fingerprint, expiry and
permitted names, then how to trust it. Copies left by an interrupted run
are removed first. An existing CA is replaced only with --force; the old
root must then be removed from every trust store it was added to, and
running snag instances switch to the new CA at each proxy's next
handshake (checked at most once a minute).
` + permitHelp + "\n" + certExitCodes,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := localca.DefaultDir()
			if err != nil {
				return err
			}
			err = createCA(cmd, dir, &c, force)
			if errors.Is(err, localca.ErrExists) {
				return fmt.Errorf("a local CA already exists in %s; use --force to replace it (its root must then be removed from trust stores)", dir)
			}
			return certCAFlags.explain(err)
		},
	}
	c.add(cmd)
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing CA")
	return cmd
}

// newCertEnsureCmd builds "snag cert ensure".
func newCertEnsureCmd() *cobra.Command {
	var c certCreateFlags
	var minRemaining time.Duration
	cmd := &cobra.Command{
		Use:   "ensure [--permit NAME]... [--allow-real-names] [--valid-for 8760h] [--min-remaining 720h]",
		Short: "Create the local CA unless a usable one exists; for scripts",
		Long: `Create the local CA as snag cert init does when there is none. When one
exists, exit 0 only if it loads, has at least --min-remaining left and
permits every --permit (upper case, subdomains, addresses and ranges inside
its permitted set count); otherwise exit 1 with the reason. It never
replaces an existing CA: use snag cert init --force for that. Copies left
by an interrupted run are removed first.
` + permitHelp + "\n" + certExitCodes,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if minRemaining < 0 {
				return usageError(errors.New("--min-remaining must not be negative"))
			}
			dir, err := localca.DefaultDir()
			if err != nil {
				return err
			}
			// Only a CA about to be created must outlive --min-remaining.
			if caFilesLeft(dir) == 0 && checkValidFor(c.validFor) == nil && minRemaining >= c.validFor {
				return usageError(fmt.Errorf("--min-remaining %s must be shorter than --valid-for %s, or a new CA would fail the next ensure", minRemaining, c.validFor))
			}
			err = createCA(cmd, dir, &c, false)
			if !errors.Is(err, localca.ErrExists) {
				return certCAFlags.explain(err)
			}
			const never = "snag cert ensure never replaces a CA: replace it with snag cert init --force"
			src := localca.NewDirSource(dir, nil)
			iss, err := src.Issuer()
			if err != nil {
				return fmt.Errorf("the local CA in %s does not load: %w; %s", dir, err, never)
			}
			info, _ := src.Info()
			if left := time.Until(info.NotAfter); left < minRemaining {
				return fmt.Errorf("the local CA in %s expires %s (in %s), sooner than --min-remaining %s; %s",
					dir, info.NotAfter.UTC().Format(time.RFC3339), left.Round(time.Minute), minRemaining, never)
			}
			for _, p := range c.permit {
				if !iss.Covers(p) {
					return fmt.Errorf("the local CA in %s does not permit --permit %q (it permits %s); %s", dir, p, strings.Join(info.Permitted, ", "), never)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "The local CA in %s is ready: sha256 %s, valid until %s, permits %s.\n",
				clean(dir), info.SHA256, info.NotAfter.UTC().Format(time.RFC3339), strings.Join(info.Permitted, ", "))
			return nil
		},
	}
	c.add(cmd)
	cmd.Flags().DurationVar(&minRemaining, "min-remaining", 720*time.Hour, "fail when an existing CA expires sooner than this")
	return cmd
}

// createCA runs localca.Create and prints the new CA with the trust
// instructions. Leftovers it swept and its warnings are printed whatever
// the outcome, so ensure reports them for an existing CA too.
func createCA(cmd *cobra.Command, dir string, c *certCreateFlags, force bool) error {
	if err := checkValidFor(c.validFor); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	before := localca.Leftovers(filepath.Dir(dir))
	var old localca.Info
	hadOld, oldName := false, ""
	// A CA is its files: an empty CA dir, whatever its mode, is none.
	if force && caFilesLeft(dir) > 0 {
		old, _ = localca.NewDirSource(dir, nil).Info()
		hadOld, oldName = true, rootName(old, dir)
	}
	info, warnings, err := localca.Create(dir, localca.CreateOptions{
		Permit: c.permit, AllowRealNames: c.allowRealNames, ValidFor: c.validFor, Force: force,
	})
	reportSwept(out, before)
	// Permit warnings describe the new CA; without one only the leftover
	// warnings apply.
	_, permitWarnings, _ := localca.CheckPermits(c.permit, c.allowRealNames)
	for _, w := range warnings {
		if err == nil || !slices.Contains(permitWarnings, w) {
			fmt.Fprintln(cmd.ErrOrStderr(), clean(w))
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Created the local CA in %s\n", clean(dir))
	printCAInfo(out, info)
	fmt.Fprintln(out)
	if hadOld {
		fp := ""
		if old.SHA256 != "" {
			fp = " (sha256 " + old.SHA256 + ")"
		}
		fmt.Fprintf(out, "The old root%s stays trusted wherever you added it until you remove it there.\n", fp)
		fmt.Fprint(out, untrustSteps(oldName))
		fmt.Fprint(out, rotateNote)
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, trustNext)
	fmt.Fprint(out, trustSteps)
	fmt.Fprint(out, keyWarning(dir))
	return nil
}

// reportSwept prints each leftover of before that no longer exists.
func reportSwept(w io.Writer, before []string) {
	for _, p := range before {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(w, "removed leftover CA copy %s\n", clean(p))
		}
	}
}

// printCAInfo prints the public facts of a CA, one per line.
func printCAInfo(w io.Writer, info localca.Info) {
	if info.Path != "" { // an ephemeral CA has no file
		fmt.Fprintf(w, "  root:          %s\n", clean(info.Path))
	}
	if info.SHA256 != "" {
		fmt.Fprintf(w, "  subject:       %s\n", clean(info.Subject))
		fmt.Fprintf(w, "  sha256:        %s\n", clean(info.SHA256))
		fmt.Fprintf(w, "  valid:         %s to %s (%s left)\n", info.NotBefore.UTC().Format(time.RFC3339),
			info.NotAfter.UTC().Format(time.RFC3339), max(time.Until(info.NotAfter), 0).Round(time.Minute))
	}
	if len(info.Permitted) > 0 {
		fmt.Fprintf(w, "  permitted:     %s\n", clean(strings.Join(info.Permitted, ", ")))
	}
	if info.IssuerSHA256 != "" {
		fmt.Fprintf(w, "  issuer sha256: %s\n", clean(info.IssuerSHA256))
	}
	if info.Error != "" {
		fmt.Fprintf(w, "  error:         %s\n", clean(info.Error))
	}
}

// checkValidFor refuses a lifetime outside the range localca.ErrValidFor
// states, before localca would read 0 as its default.
func checkValidFor(d time.Duration) error {
	if d < 24*time.Hour || d > 43800*time.Hour {
		return localca.ErrValidFor
	}
	return nil
}

// snagRootName matches the root names snag makes; no other text goes into
// a printed command, where a quote or $( would run when pasted.
var snagRootName = regexp.MustCompile(`^snag local CA [0-9a-f]{8}$`)

// rootName is the name trust stores list the root of the CA in dir under:
// the subject of root.pem (in info), else the issuer of ca.pem, else "".
func rootName(info localca.Info, dir string) string {
	caPEM, _ := fsutil.OpenNoFollowRegular(filepath.Join(dir, "ca.pem"), 64<<10, false)
	for i, raw := range [][]byte{[]byte(info.RootPEM), caPEM} {
		b, _ := pem.Decode(raw)
		if b == nil {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue
		}
		name := c.Subject.CommonName
		if i == 1 {
			name = c.Issuer.CommonName
		}
		if snagRootName.MatchString(name) {
			return name
		}
	}
	return ""
}

// caFilesLeft counts the CA files present in dir; a name that cannot be
// read, as under a non-directory, counts as absent.
func caFilesLeft(dir string) int {
	n := 0
	for _, f := range []string{"root.pem", "ca.pem", "ca-key.pem"} {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			n++
		}
	}
	return n
}

// loadCA describes the CA in dir after a full load, so a key that does
// not match shows in Error too. ok is false when there is none.
func loadCA(dir string) (localca.Info, bool) {
	src := localca.NewDirSource(dir, nil)
	_, err := src.Issuer()
	info, ok := src.Info()
	if ok && info.Error == "" && err != nil {
		info.Error = clean(err.Error())
	}
	return info, ok
}

// newCertExportCmd builds "snag cert export".
func newCertExportCmd() *cobra.Command {
	var output, expect string
	var fromAPI bool
	var cf clientFlags
	cmd := &cobra.Command{
		Use:   "export [-o FILE] [--from-api] [--expect-sha256 HEX]",
		Short: "Print the root certificate of the local CA, never a key",
		Long: `Print the root certificate (PEM) of the local CA to stdout, or write it to
FILE. A new FILE gets mode 0644 minus the umask; a replaced file keeps its
mode, and is replaced atomically. A symbolic link, FIFO, device or other
file that is not a regular file is refused. With --expect-sha256, nothing
is written and the exit status is 1 unless the root's SHA-256 fingerprint
is HEX. A CA that does not load is not exported.

--from-api exports the CA of the running snag instead, read from its
control API (GET /v1/ca) like other commands that talk to it ($SNAG_API,
$SNAG_TOKEN or the token file, --api): the way to get the root of an
--ephemeral-ca instance. The root then crosses plain HTTP; --expect-sha256
guards against reading the wrong instance.

` + trustNext + "\n\n" + trustSteps + "\n" + certExitCodes,
		Example: "  snag cert export -o snag-ca.pem",
		Args:    noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			want := ""
			// An empty value is an error, not "no pin": a script with an
			// unset variable must not export unchecked.
			if cmd.Flags().Changed("expect-sha256") {
				var err error
				if want, err = parseSHA256(expect); err != nil {
					return usageError(err)
				}
			}
			if err := needFromAPI(cmd, fromAPI); err != nil {
				return err
			}
			var info localca.Info
			if fromAPI {
				ci, base, err := caFromAPI(cmd, &cf)
				if err != nil {
					return err
				}
				info = localca.Info(*ci)
				switch {
				case info.Source == "none":
					return fmt.Errorf("%s; create one with snag cert init, or start snag with --ephemeral-ca", noCAFromAPI(base, info))
				case info.Error != "":
					return fmt.Errorf("the local CA of the snag at %s does not load: %s", base, clean(info.Error))
				}
				// What is written is then exactly one certificate, the one
				// whose fingerprint is compared below.
				if _, err := ci.CertPool(); err != nil {
					return fmt.Errorf("the snag at %s sent an unusable root certificate (%s); nothing written", base, clean(err.Error()))
				}
				// CertPool compared the trimmed text with the canonical PEM
				// of its one block; the padding around it is not written.
				info.RootPEM = strings.TrimSpace(info.RootPEM) + "\n"
				if info.SHA256 == "" {
					return fmt.Errorf("the snag at %s sent no root fingerprint; nothing written", base)
				}
			} else {
				dir, err := localca.DefaultDir()
				if err != nil {
					return err
				}
				var ok bool
				info, ok = loadCA(dir)
				switch {
				case !ok:
					return fmt.Errorf("no local CA in %s; create one with snag cert init", dir)
				case info.Error != "":
					return fmt.Errorf("the local CA in %s does not load: %s", dir, info.Error)
				}
			}
			switch {
			case want != "" && info.SHA256 != want:
				return fmt.Errorf("the local CA's root fingerprint is %s, not the expected %s; nothing written", info.SHA256, want)
			}
			if output == "" || output == "-" {
				_, err := io.WriteString(cmd.OutOrStdout(), info.RootPEM)
				return err
			}
			if err := writeRegularFileAtomic(output, []byte(info.RootPEM), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "exported the root certificate (sha256 %s) to %s\n", clean(info.SHA256), clean(output))
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write to FILE instead of stdout")
	cmd.Flags().StringVar(&expect, "expect-sha256", "", "fail and write nothing unless the root's SHA-256 fingerprint is `HEX`")
	cmd.Flags().BoolVar(&fromAPI, "from-api", false, "export the CA of the running snag, read from its control API")
	addClientFlags(cmd, &cf)
	return cmd
}

// needFromAPI refuses --api and --api-host without --from-api, where they
// would be ignored.
func needFromAPI(cmd *cobra.Command, fromAPI bool) error {
	for _, name := range []string{"api", "api-host"} {
		if !fromAPI && cmd.Flags().Changed(name) {
			return usageError(fmt.Errorf("--%s needs --from-api", name))
		}
	}
	return nil
}

// caFromAPI reads the CA of the running snag f names (GET /v1/ca) and
// returns it with the API's address, cleaned for printing.
func caFromAPI(cmd *cobra.Command, f *clientFlags) (*client.CAInfo, string, error) {
	c, err := f.client()
	if err != nil {
		return nil, "", err
	}
	defer c.Close()
	ci, err := c.CA(cmd.Context())
	return ci, clean(c.BaseURL()), err
}

// noCAFromAPI says that the snag at base has no CA, and why if it said.
func noCAFromAPI(base string, info localca.Info) string {
	s := "the snag at " + base + " has no local CA"
	if info.Error != "" {
		s += " (" + clean(info.Error) + ")"
	}
	return s
}

// certStatus is what status --json prints.
type certStatus struct {
	localca.Info
	Leftovers []string `json:"leftovers,omitempty"`
}

// newCertStatusCmd builds "snag cert status".
func newCertStatusCmd() *cobra.Command {
	var asJSON, fromAPI bool
	var cf clientFlags
	cmd := &cobra.Command{
		Use:   "status [--json] [--from-api]",
		Short: "Show the local CA: path, fingerprint, validity, permitted names, problems",
		Long: `Show the local CA without any key material: root path, subject, SHA-256
fingerprint, validity, permitted names, the issuing certificate's
fingerprint and why it does not load, if it does not. Copies left by an
interrupted run (ca.tmp-*, ca.prev-*) are listed. --json prints the same
as one object. The exit status is 1 when there is no CA, it does not load
or leftovers exist.

--from-api shows the CA of the running snag instead, read from its control
API (GET /v1/ca) like other commands that talk to it; local leftovers are
not checked then, and the exit status is 1 when it has no CA or its CA
does not load.

` + certExitCodes,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := needFromAPI(cmd, fromAPI); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if fromAPI {
				ci, base, err := caFromAPI(cmd, &cf)
				if err != nil {
					return err
				}
				info := localca.Info(*ci)
				switch {
				case asJSON:
					if err := writeJSON(out, certStatus{Info: info}); err != nil {
						return err
					}
				case info.Source == "none":
					fmt.Fprintln(out, noCAFromAPI(base, info))
				default:
					fmt.Fprintf(out, "Local CA of the snag at %s\n", base)
					fmt.Fprintf(out, "  source:        %s\n", clean(info.Source))
					printCAInfo(out, info)
				}
				if info.Source == "none" || info.Error != "" {
					return withCode(codeFailure, nil)
				}
				return nil
			}
			dir, err := localca.DefaultDir()
			if err != nil {
				return err
			}
			info, ok := loadCA(dir)
			left := localca.Leftovers(filepath.Dir(dir))
			for _, p := range left {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: leftover CA copy at %s (contains a private key); run snag cert rm or snag cert init to remove it\n", clean(p))
			}
			switch {
			case asJSON:
				if err := writeJSON(out, certStatus{Info: info, Leftovers: left}); err != nil {
					return err
				}
			case !ok:
				fmt.Fprintf(out, "no local CA in %s; create one with snag cert init\n", clean(dir))
			default:
				fmt.Fprintln(out, "Local CA")
				printCAInfo(out, info)
			}
			if !ok || info.Error != "" || len(left) > 0 {
				return withCode(codeFailure, nil)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&fromAPI, "from-api", false, "show the CA of the running snag, read from its control API")
	addClientFlags(cmd, &cf)
	return cmd
}

// newCertRmCmd builds "snag cert rm".
func newCertRmCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "rm [--yes]",
		Short: "Delete the local CA and its key, and print how to untrust its root",
		Long: `Delete the local CA (root.pem, ca.pem, ca-key.pem and the directory) and
copies left by an interrupted run, then print the root's fingerprint and
how to remove it from trust stores. A file with a loose mode or bad
contents is deleted too; a symbolic link or an entry of another user is
refused. On a terminal it asks first unless --yes is given; when stdin is
not a terminal, --yes is required. The exit status is 0 also when there was
no CA but leftover copies were removed, and 1 when there was nothing to
remove.

` + certExitCodes,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := localca.DefaultDir()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			info, _ := localca.NewDirSource(dir, nil).Info()
			before := localca.Leftovers(filepath.Dir(dir))
			// A CA is its files: an empty CA dir, whatever its mode, is none.
			filesBefore := caFilesLeft(dir)
			hadCA := filesBefore > 0
			// With no CA and no leftovers there is nothing to confirm, and
			// without --yes nothing unconfirmed is removed: not a CA another
			// command creates while rm runs.
			if !yes && !hadCA && len(before) == 0 {
				return fmt.Errorf("no local CA in %s; nothing to remove", dir)
			}
			if !yes {
				if !stdinIsTerminal(cmd.InOrStdin()) {
					return usageError(errors.New("snag cert rm needs --yes when stdin is not a terminal"))
				}
				fp := ""
				if info.SHA256 != "" {
					fp = " (sha256 " + info.SHA256 + ")"
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Delete the local CA in %s%s and its private key? [y/N] ", clean(dir), fp)
				line, _ := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), 256)).ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
					return errors.New("not removed")
				}
			}
			// Read before Remove: afterwards the name may be gone with the files.
			name := rootName(info, dir)
			warnings, err := localca.Remove(dir)
			reportSwept(out, before)
			for _, w := range warnings {
				fmt.Fprintln(cmd.ErrOrStderr(), clean(w))
			}
			if err == nil && len(localca.Leftovers(filepath.Dir(dir))) > 0 {
				err = errors.New("a leftover CA copy with a private key could not be removed; see the warnings above")
			}
			switch {
			case errors.Is(err, localca.ErrNoCA):
				return fmt.Errorf("no local CA in %s; nothing to remove", dir)
			case !hadCA && err == nil:
				fmt.Fprintf(out, "no local CA in %s; removed only the leftover copies above\n", clean(dir))
				return nil
			// Once a CA file is gone snag may no longer be able to show the
			// root, so the untrust steps are printed whatever failed after.
			case !hadCA || err != nil && caFilesLeft(dir) == filesBefore:
				return err
			}
			fp := ""
			if info.SHA256 != "" {
				fp = " (sha256 " + info.SHA256 + ")"
			}
			what := "the local CA"
			if caFilesLeft(dir) > 0 {
				what = "part of the local CA"
			}
			fmt.Fprintf(out, "Removed %s%s from %s.\n\n", what, fp, clean(dir))
			fmt.Fprint(out, untrustSteps(name))
			fmt.Fprintln(out, "Anyone who obtains ca-key.pem can impersonate the permitted names to programs that trust this root;"+
				" a copy in a backup or a synced folder stays usable until the root is removed from every trust store.")
			fmt.Fprintln(out)
			fmt.Fprint(out, removeNote)
			return err
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}
