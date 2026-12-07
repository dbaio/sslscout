// Package checker connects to TLS targets, validates the certificate they
// present and classifies the result according to the report.json v2 contract.
package checker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"time"
)

// Defaults used when Options comes in incomplete.
const (
	DefaultTimeout               = 10 * time.Second
	DefaultRetries               = 3
	DefaultRetryBackoff          = 2 * time.Second
	DefaultAlertThresholdDays    = 15
	DefaultCriticalThresholdDays = 7
)

// Result is one item of "results" in report.json v2.
// The field order here is the order they come out in the JSON.
type Result struct {
	Domain string `json:"domain"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	// StartTLS names the plaintext protocol that was upgraded before the
	// handshake. Absent means implicit TLS. It is reported because the port
	// alone does not say it: "mail.example.com:587" gets the negotiation
	// inferred, and an operator reading the report should see which one.
	StartTLS StartTLS `json:"starttls,omitempty"`
	Status   Status   `json:"status"`
	Valid    bool     `json:"valid"`
	// ExpiryStatus is the countdown verdict (warning or critical) that the
	// opt-in P-256 policy replaced with invalid. A result carries one status,
	// but such a host has two problems, and the alert and the alert history
	// need the second one too. Absent in every other case.
	ExpiryStatus  Status     `json:"expiry_status,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	IssuedAt      *time.Time `json:"issued_at,omitempty"`
	DaysRemaining int        `json:"days_remaining"`
	Subject       string     `json:"subject,omitempty"`
	Issuer        string     `json:"issuer,omitempty"`
	SerialNumber  string     `json:"serial_number,omitempty"`
	DNSNames      []string   `json:"dns_names,omitempty"`
	TLSVersion    string     `json:"tls_version,omitempty"`
	CipherSuite   string     `json:"cipher_suite,omitempty"`
	// KeyExchange is the key exchange the handshake settled on:
	// "X25519MLKEM768", "X25519", "P-256"... or "RSA" for a TLS 1.2 RSA key
	// exchange, which has no group at all.
	KeyExchange string `json:"key_exchange,omitempty"`
	// PostQuantum says whether that key exchange is built on ML-KEM, which
	// protects a recorded session from being decrypted later by a quantum
	// computer. It says nothing about the certificate. A pointer, so that
	// false and "no handshake" stay apart.
	PostQuantum *bool `json:"post_quantum,omitempty"`
	// PQFallback marks a server that only completed the handshake once ML-KEM
	// was withdrawn, twice in a row: it, or something in front of it, cannot
	// take a post-quantum ClientHello. Browsers that offer ML-KEM, as Chrome
	// does, may fail against it.
	PQFallback bool `json:"pq_fallback,omitempty"`
	// The chain fields appear together, and only when an intermediate the
	// server sent expires BEFORE the leaf. That is the case worth a field:
	// nothing in the leaf's own dates hints at it, and when the intermediate
	// goes, the site goes with it.
	ChainExpiresAt     *time.Time `json:"chain_expires_at,omitempty"`
	ChainDaysRemaining *int       `json:"chain_days_remaining,omitempty"`
	ChainSubject       string     `json:"chain_subject,omitempty"`
	// Chain lists every certificate of the chain with its key, leaf first.
	Chain []ChainCert `json:"chain,omitempty"`
	// P256CA is the Chrome P-256 rule: true when the chain goes through a CA
	// whose key is ECDSA P-256 (see P256CADistrustAt). It is a pointer so that
	// "checked, not affected" (false) and "nothing to check" (absent) stay
	// apart in the JSON. P256CASubject names the CA when it is true.
	P256CA        *bool  `json:"p256_ca,omitempty"`
	P256CASubject string `json:"p256_ca_subject,omitempty"`
	// P256SiteKey says whether the site's own key is ECDSA P-256. That is
	// outside Chrome's rule, which is about CA keys, but Google recommends
	// moving server keys off P-256 too. A pointer, like P256CA.
	P256SiteKey *bool `json:"p256_site_key,omitempty"`
	// MetadataInsecure marks that the certificate fields above came from a
	// handshake WITHOUT verification (the golden-rule diagnostic pass), not
	// from the verified connection. They are data to investigate the problem,
	// not proof of anything: an attacker on the path controls what shows up here.
	MetadataInsecure bool      `json:"metadata_insecure,omitempty"`
	CheckedAt        time.Time `json:"checked_at"`
	DurationMS       int64     `json:"duration_ms"`
	Attempts         int       `json:"attempts"`
	Error            string    `json:"error,omitempty"`
	ErrorKind        ErrorKind `json:"error_kind,omitempty"`
}

// Options controls one check.
type Options struct {
	Timeout               time.Duration // timeout of each attempt
	Retries               int           // attempts on transient failures (>= 1)
	RetryBackoff          time.Duration // base of the linear backoff (2s, 4s, ...)
	AlertThresholdDays    int
	CriticalThresholdDays int
	// AlertP256CA turns a chain with an ECDSA P-256 CA key into a failure
	// (status invalid, error_kind p256_ca). Off by default: the check is then
	// reported but changes no status.
	AlertP256CA bool
	Now         func() time.Time // injectable in tests
	// roots replaces the system trust store; tests only, so that a local
	// server can pass verification.
	roots *x509.CertPool
}

func (o Options) normalized() Options {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Retries < 1 {
		o.Retries = DefaultRetries
	}
	if o.RetryBackoff < 0 {
		o.RetryBackoff = 0
	} else if o.RetryBackoff == 0 {
		o.RetryBackoff = DefaultRetryBackoff
	}
	if o.AlertThresholdDays <= 0 {
		o.AlertThresholdDays = DefaultAlertThresholdDays
	}
	if o.CriticalThresholdDays <= 0 {
		o.CriticalThresholdDays = DefaultCriticalThresholdDays
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Check verifies one target ("domain", "domain:port" or a URL) and always
// returns a Result — failures become status/error_kind, never a bare error.
func Check(ctx context.Context, target string, opts Options) Result {
	parsed, err := ParseTarget(target)
	if err != nil {
		return Result{
			Domain:    target,
			CheckedAt: opts.normalized().Now().UTC(),
			Status:    StatusError,
			ErrorKind: KindOther,
			Error:     err.Error(),
		}
	}
	return CheckTarget(ctx, parsed, opts)
}

// CheckTarget is Check on an already parsed target. Callers that keep a
// []Target should use it: Target.String() is lossy on purpose (it drops the
// STARTTLS negotiation, which is not part of the report contract), so a
// round-trip through the string form would silently check the wrong thing.
func CheckTarget(ctx context.Context, target Target, opts Options) Result {
	opts = opts.normalized()
	start := time.Now()

	res := Result{
		Domain:    target.String(),
		Host:      target.Host,
		Port:      target.Port,
		StartTLS:  target.StartTLS,
		CheckedAt: opts.Now().UTC(),
	}

	out := handshake(ctx, target, opts)
	res.Attempts = out.attempts

	if out.failed == nil {
		state := out.state
		if !out.pq {
			state, res.PQFallback = settlePQ(ctx, target, opts, false, state)
		}
		res.applyCertificate(state, opts)
		if res.Status == "" { // no certificate presented
			res.Status = StatusError
			res.ErrorKind = KindNoCertificate
			res.Error = "the server presented no certificate"
		}
		res.Valid = res.Status.Valid()
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}

	failed := out.failed
	res.Status = failed.class.status
	res.ErrorKind = failed.class.kind
	res.Error = failed.err.Error()

	// Golden rule: when *verification* fails we reconnect with
	// InsecureSkipVerify only to extract diagnostic metadata. The status stays
	// expired/invalid — the reconnection never validates the domain.
	if failed.class.certErr {
		if state, fallback, err := insecureHandshake(ctx, target, opts, out.pq); err == nil {
			res.applyMetadata(state, opts)
			res.refineCertStatus(state, opts)
			res.PQFallback = fallback
			// Flag the provenance: this metadata was NOT verified.
			res.MetadataInsecure = true
		}
	}

	res.Valid = res.Status.Valid()
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

type handshakeFailure struct {
	err   error
	class failure
}

type handshakeOutcome struct {
	state    tls.ConnectionState
	failed   *handshakeFailure // nil on success
	attempts int
	// pq is whether the last handshake offered ML-KEM. It turns false after a
	// handshake that offered it died the way an intolerant server makes it
	// die (see pqIntolerance), and stays false for the attempts that follow.
	pq bool
}

// handshake attempts the handshake with full verification, retrying transient
// failures only, with a linear backoff.
//
// The first attempt offers the post-quantum key exchange, as Chrome does. If
// the handshake dies mid-way, the next attempt goes without it. That attempt
// is a different question rather than a repeat of the same one, so it happens
// even when the retry budget is spent, and even after a failure that would
// not be retried on its own (an alert). A host that is merely down costs no
// more than before: a refused or unreachable connection never gets that far.
func handshake(ctx context.Context, target Target, opts Options) handshakeOutcome {
	out := handshakeOutcome{pq: true}
	budget := opts.Retries

	for attempt := 1; attempt <= budget; attempt++ {
		out.attempts = attempt
		st, err := dial(ctx, target, opts, false, out.pq)
		if err == nil {
			out.state, out.failed = st, nil
			return out
		}
		class := classify(err)
		out.failed = &handshakeFailure{err: err, class: class}

		withdrawn := false
		if out.pq && ctx.Err() == nil && pqIntolerance(err) {
			out.pq, withdrawn = false, true
			if attempt == budget {
				budget++
			}
		}

		if (!class.retryable && !withdrawn) || attempt == budget || ctx.Err() != nil {
			break
		}
		if !class.retryable {
			continue // an alert: nothing to wait out
		}
		wait := time.Duration(attempt) * opts.RetryBackoff
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return out
			case <-t.C:
			}
		}
	}
	return out
}

// insecureHandshake is the diagnostic reconnection of the golden rule. pq says
// whether the verified attempts still offered ML-KEM when they stopped; when
// they did not, the same question is settled here, so the report can tell an
// intolerant server even on a site whose certificate is broken.
func insecureHandshake(ctx context.Context, target Target, opts Options, pq bool) (tls.ConnectionState, bool, error) {
	if pq {
		st, err := dial(ctx, target, opts, true, true)
		return st, false, err
	}
	classic, err := dial(ctx, target, opts, true, false)
	if err != nil {
		return classic, false, err
	}
	st, fallback := settlePQ(ctx, target, opts, true, classic)
	return st, fallback, nil
}

// dial connects, runs any STARTTLS dialogue and performs the TLS handshake.
// pq offers the post-quantum key exchange (Go's default groups); without it
// only the classical groups are offered.
func dial(ctx context.Context, target Target, opts Options, insecure, pq bool) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()

	// The same deadline covers the plaintext dialogue. Without it a server that
	// accepts the connection and then says nothing would hang this check for as
	// long as the kernel allows, because the STARTTLS exchange happens outside
	// any context-aware API.
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return tls.ConnectionState{}, err
		}
	}

	if target.StartTLS != StartTLSNone {
		if err := startTLS(conn, target.StartTLS); err != nil {
			return tls.ConnectionState{}, err
		}
	}

	config := &tls.Config{
		ServerName:         target.Host,
		RootCAs:            opts.roots,
		InsecureSkipVerify: insecure, //nolint:gosec // diagnostic path only
		// Monitoring has to see old servers; certificate validation is
		// unchanged, this only widens the handshakes we accept.
		MinVersion:   tls.VersionTLS10,
		CipherSuites: legacyCipherSuites,
	}
	if !pq {
		config.CurvePreferences = classicalGroups
	}
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, &handshakeError{err: err}
	}
	return tlsConn.ConnectionState(), nil
}

// applyCertificate fills in the metadata and sets the happy-path status.
func (r *Result) applyCertificate(state tls.ConnectionState, opts Options) {
	if len(state.PeerCertificates) == 0 {
		return
	}
	r.applyMetadata(state, opts)

	// The thresholds run against the whole chain, not just the leaf: a site
	// whose intermediate dies in three days is in trouble in three days,
	// however far away its own certificate looks.
	switch days := r.EffectiveDaysRemaining(); {
	case days < 0:
		// Defensive: verification passed, so this is a clock race.
		r.Status = StatusExpired
		r.ErrorKind = KindExpired
	case days <= opts.CriticalThresholdDays:
		r.Status = StatusCritical
	case days <= opts.AlertThresholdDays:
		r.Status = StatusWarning
	default:
		r.Status = StatusOK
	}
	r.applyP256Policy(opts)
}

// HasCountdown reports whether the expiry countdown still drives the alerts:
// true for the statuses that passed verification, and for a P-256 failure
// that replaced one of them. Without the second case an opted-in P-256 alert
// would silence the 30/14/7/3/1-day reminders of a certificate about to expire.
func (r Result) HasCountdown() bool {
	return r.Status.Valid() || r.ExpiryStatus != ""
}

// EffectiveDaysRemaining is the deadline that actually matters: the leaf's,
// unless an intermediate in the chain expires first.
func (r Result) EffectiveDaysRemaining() int {
	if r.ChainDaysRemaining != nil && *r.ChainDaysRemaining < r.DaysRemaining {
		return *r.ChainDaysRemaining
	}
	return r.DaysRemaining
}

// applyMetadata copies the leaf certificate data into the Result.
func (r *Result) applyMetadata(state tls.ConnectionState, opts Options) {
	if len(state.PeerCertificates) == 0 {
		return
	}
	cert := state.PeerCertificates[0]
	now := opts.Now()

	expires := cert.NotAfter.UTC()
	issued := cert.NotBefore.UTC()
	r.ExpiresAt = &expires
	r.IssuedAt = &issued
	r.DaysRemaining = daysRemaining(now, cert.NotAfter)
	r.Subject = subjectName(cert)
	r.Issuer = issuerName(cert)
	if cert.SerialNumber != nil {
		r.SerialNumber = fmt.Sprintf("%x", cert.SerialNumber)
	}
	r.DNSNames = cert.DNSNames
	r.TLSVersion = versionName(state.Version)
	if state.CipherSuite != 0 {
		r.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	}
	r.applyKeyExchange(state)
	r.applyChain(state, opts)
	r.applyKeys(state)
}

// applyChain records the earliest expiry among the intermediates the server
// sent, and only when it falls before the leaf's.
//
// This is the failure that took half the web down when AddTrust and DST Root X3
// went: every leaf was months from expiring, and every leaf was useless. A
// checker that reads PeerCertificates[0] and stops cannot see it coming.
func (r *Result) applyChain(state tls.ConnectionState, opts Options) {
	if len(state.PeerCertificates) < 2 {
		return
	}
	leaf := state.PeerCertificates[0]

	var earliest *x509.Certificate
	for _, cert := range state.PeerCertificates[1:] {
		// A self-signed certificate this far down the chain is the root, which
		// servers send out of habit. Ignore it: trust comes from the local
		// store, and the copy that counts is the one there, with its own dates.
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			continue
		}
		if !cert.NotAfter.Before(leaf.NotAfter) {
			continue
		}
		if earliest == nil || cert.NotAfter.Before(earliest.NotAfter) {
			earliest = cert
		}
	}
	if earliest == nil {
		return
	}

	expires := earliest.NotAfter.UTC()
	days := daysRemaining(opts.Now(), earliest.NotAfter)
	r.ChainExpiresAt = &expires
	r.ChainDaysRemaining = &days
	r.ChainSubject = subjectName(earliest)
}

// refineCertStatus uses the diagnostic metadata to tell "expired" apart from
// "not yet valid" — x509 uses the same reason (Expired) for both cases.
func (r *Result) refineCertStatus(state tls.ConnectionState, opts Options) {
	if len(state.PeerCertificates) == 0 {
		return
	}
	cert := state.PeerCertificates[0]
	now := opts.Now()

	switch {
	case now.After(cert.NotAfter):
		r.Status = StatusExpired
		r.ErrorKind = KindExpired
	case now.Before(cert.NotBefore):
		r.Status = StatusInvalid
		r.ErrorKind = KindNotYetValid
	case r.ErrorKind == KindExpired:
		// Classified as expired, yet the leaf is inside its validity window:
		// the problem is in the chain (some intermediate/root out of validity).
		r.Status = StatusInvalid
		r.ErrorKind = KindUntrusted
	}
}

func daysRemaining(now, notAfter time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

func subjectName(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	return cert.Subject.String()
}

func issuerName(cert *x509.Certificate) string {
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	if len(cert.Issuer.Organization) > 0 {
		return cert.Issuer.Organization[0]
	}
	return cert.Issuer.String()
}
