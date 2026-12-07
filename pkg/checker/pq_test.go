package checker

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// pki is a root the checker is told to trust and leaf certificates for
// "localhost" under it, one ECDSA and one RSA (the RSA key exchange and the
// RSA cipher suites need an RSA certificate).
type pki struct {
	roots *x509.CertPool
	ecdsa tls.Certificate
	rsa   tls.Certificate
}

func newPKI(t *testing.T) pki {
	t.Helper()
	now := time.Now()
	root := issue(t, "Test Root", elliptic.P384(), nil, true, now)
	leaf := issue(t, "localhost", elliptic.P256(), root, false, now)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("could not generate the RSA key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(200 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}, root.cert, &rsaKey.PublicKey, root.key)
	if err != nil {
		t.Fatalf("could not create the RSA leaf: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	return pki{
		roots: pool,
		ecdsa: tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key},
		rsa:   tls.Certificate{Certificate: [][]byte{der}, PrivateKey: rsaKey},
	}
}

// serveTLS runs a TLS server on 127.0.0.1 that completes each handshake and
// hangs up, and returns its address.
func serveTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("could not start the TLS server: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// front puts a middlebox in front of backend. It reads the first TLS record
// of each connection (the ClientHello) and hangs up when drop says so, the way
// broken servers and firewalls met the post-quantum key share; otherwise it
// relays the connection untouched. n counts the connections from 1. It
// returns the target to check, by name so the certificate matches, and the
// connection counter.
func front(t *testing.T, backend string, drop func(n int32, helloSize int) bool) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not start the middlebox: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	var count atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn, n int32) {
				defer c.Close()
				deadline := time.Now().Add(5 * time.Second)
				_ = c.SetDeadline(deadline)
				header := make([]byte, 5)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				body := make([]byte, int(header[3])<<8|int(header[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if drop(n, len(body)) {
					return // the client sees the connection close mid-handshake
				}
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				_ = b.SetDeadline(deadline)
				if _, err := b.Write(append(header, body...)); err != nil {
					return
				}
				go func() { _, _ = io.Copy(b, c) }()
				_, _ = io.Copy(c, b)
			}(c, count.Add(1))
		}
	}()
	return byName(ln.Addr().String()), &count
}

// byName turns 127.0.0.1:port into localhost:port, the name on the leaf.
func byName(addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	return "localhost:" + port
}

// A ClientHello with an ML-KEM key share runs well over a kilobyte; without
// one it stays a few hundred bytes.
const bigHello = 1000

func trusted(p pki) Options {
	opts := testOptions(time.Now())
	opts.roots = p.roots
	return opts
}

func TestKeyExchangeIsReported(t *testing.T) {
	p := newPKI(t)
	cases := []struct {
		name     string
		cfg      *tls.Config
		wantKex  string
		wantPQ   bool
		wantVers string
	}{
		{"post-quantum by default", &tls.Config{}, "X25519MLKEM768", true, "TLS 1.3"},
		{"classical X25519", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, "X25519", false, "TLS 1.3"},
		{"classical P-256", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, "P-256", false, "TLS 1.3"},
		{"TLS 1.2 has no ML-KEM", &tls.Config{MaxVersion: tls.VersionTLS12}, "X25519", false, "TLS 1.2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Certificates = []tls.Certificate{p.ecdsa}
			addr := serveTLS(t, tc.cfg)

			res := Check(context.Background(), byName(addr), trusted(p))

			if !res.Status.Valid() {
				t.Fatalf("status = %q, want a valid one (error: %s)", res.Status, res.Error)
			}
			if res.KeyExchange != tc.wantKex {
				t.Errorf("key_exchange = %q, want %q", res.KeyExchange, tc.wantKex)
			}
			if res.PostQuantum == nil || *res.PostQuantum != tc.wantPQ {
				t.Errorf("post_quantum = %v, want %v", res.PostQuantum, tc.wantPQ)
			}
			if res.PQFallback {
				t.Error("pq_fallback should be false: nothing failed")
			}
			if res.TLSVersion != tc.wantVers {
				t.Errorf("tls_version = %q, want %q", res.TLSVersion, tc.wantVers)
			}
			if res.Attempts != 1 {
				t.Errorf("attempts = %d, want 1", res.Attempts)
			}
		})
	}
}

// TestOldServersStayReadable guards what the go.mod bump could have cost: Go
// no longer offers these by default, and Go 1.27 removed the settings that
// brought them back. The checker asks for them itself.
func TestOldServersStayReadable(t *testing.T) {
	p := newPKI(t)
	cases := []struct {
		name     string
		cfg      *tls.Config
		wantKex  string
		wantVers string
	}{
		{"RSA key exchange", &tls.Config{
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		}, "RSA", "TLS 1.2"},
		{"RSA key exchange with 3DES", &tls.Config{
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
		}, "RSA", "TLS 1.2"},
		{"ECDHE with 3DES", &tls.Config{
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
		}, "X25519", "TLS 1.2"},
		{"TLS 1.0 only", &tls.Config{
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS10,
		}, "X25519", "TLS 1.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Certificates = []tls.Certificate{p.rsa}
			addr := serveTLS(t, tc.cfg)

			res := Check(context.Background(), byName(addr), trusted(p))

			if !res.Status.Valid() {
				t.Fatalf("status = %q, want a valid one (error: %s)", res.Status, res.Error)
			}
			if res.TLSVersion != tc.wantVers {
				t.Errorf("tls_version = %q, want %q", res.TLSVersion, tc.wantVers)
			}
			if res.KeyExchange != tc.wantKex {
				t.Errorf("key_exchange = %q, want %q", res.KeyExchange, tc.wantKex)
			}
			if res.PostQuantum == nil || *res.PostQuantum {
				t.Errorf("post_quantum = %v, want false", res.PostQuantum)
			}
			if res.ExpiresAt == nil {
				t.Error("the certificate should have been read")
			}
		})
	}
}

func TestPQIntolerantServer(t *testing.T) {
	p := newPKI(t)
	backend := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.ecdsa}})
	target, conns := front(t, backend, func(_ int32, size int) bool { return size > bigHello })

	res := Check(context.Background(), target, trusted(p))

	if !res.Status.Valid() {
		t.Fatalf("status = %q, want a valid one (error: %s)", res.Status, res.Error)
	}
	if !res.PQFallback {
		t.Error("pq_fallback should be true: only the classical handshake went through")
	}
	if res.PostQuantum == nil || *res.PostQuantum {
		t.Errorf("post_quantum = %v, want false", res.PostQuantum)
	}
	if res.KeyExchange != "X25519" {
		t.Errorf("key_exchange = %q, want X25519", res.KeyExchange)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2 (with ML-KEM, then without)", res.Attempts)
	}
	// With ML-KEM, without, and once more with it to rule out a blip.
	if got := conns.Load(); got != 3 {
		t.Errorf("connections = %d, want 3", got)
	}
}

// TestPQFallbackEvenWithOneAttempt: going without ML-KEM is a different
// question, not a retry, so a budget of one attempt does not stop it.
func TestPQFallbackEvenWithOneAttempt(t *testing.T) {
	p := newPKI(t)
	backend := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.ecdsa}})
	target, _ := front(t, backend, func(_ int32, size int) bool { return size > bigHello })

	opts := trusted(p)
	opts.Retries = 1
	res := Check(context.Background(), target, opts)

	if !res.Status.Valid() {
		t.Fatalf("status = %q, want a valid one (error: %s)", res.Status, res.Error)
	}
	if !res.PQFallback || res.Attempts != 2 {
		t.Errorf("pq_fallback = %v, attempts = %d; want true, 2", res.PQFallback, res.Attempts)
	}
}

// TestPQBlipIsNotIntolerance: a server that drops one connection and then
// takes the post-quantum handshake fine is not flagged.
func TestPQBlipIsNotIntolerance(t *testing.T) {
	p := newPKI(t)
	backend := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.ecdsa}})
	target, conns := front(t, backend, func(n int32, _ int) bool { return n == 1 })

	res := Check(context.Background(), target, trusted(p))

	if !res.Status.Valid() {
		t.Fatalf("status = %q, want a valid one (error: %s)", res.Status, res.Error)
	}
	if res.PQFallback {
		t.Error("pq_fallback should be false: the post-quantum handshake worked on the retry")
	}
	if res.PostQuantum == nil || !*res.PostQuantum || res.KeyExchange != "X25519MLKEM768" {
		t.Errorf("post_quantum = %v, key_exchange = %q; want true, X25519MLKEM768",
			res.PostQuantum, res.KeyExchange)
	}
	if got := conns.Load(); got != 3 {
		t.Errorf("connections = %d, want 3", got)
	}
}

// TestPQIntolerantBehindBrokenCertificate: the diagnostic pass settles the
// same question, so a site with two problems shows both.
func TestPQIntolerantBehindBrokenCertificate(t *testing.T) {
	p := newPKI(t)
	backend := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p.ecdsa}})
	target, _ := front(t, backend, func(_ int32, size int) bool { return size > bigHello })

	res := Check(context.Background(), target, testOptions(time.Now())) // root not trusted

	if res.Status != StatusInvalid || res.ErrorKind != KindUntrusted {
		t.Fatalf("status/kind = %q/%q, want invalid/untrusted (error: %s)", res.Status, res.ErrorKind, res.Error)
	}
	if !res.MetadataInsecure || res.ExpiresAt == nil {
		t.Error("the diagnostic pass should have read the certificate")
	}
	if !res.PQFallback {
		t.Error("pq_fallback should be true on the diagnostic pass too")
	}
	if res.PostQuantum == nil || *res.PostQuantum {
		t.Errorf("post_quantum = %v, want false", res.PostQuantum)
	}
	if res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", res.Attempts)
	}
}

func TestPQIntolerance(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: illegal parameter")}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"closed mid-handshake", &handshakeError{io.EOF}, true},
		{"reset mid-handshake", &handshakeError{syscall.ECONNRESET}, true},
		{"hung mid-handshake", &handshakeError{context.DeadlineExceeded}, true},
		{"alert", &handshakeError{alert}, true},
		{"untrusted certificate", &handshakeError{x509.UnknownAuthorityError{}}, false},
		{"not TLS at all", &handshakeError{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}}, false},
		{"cancelled", &handshakeError{context.Canceled}, false},
		{"refused: no handshake yet", refused, false},
		{"closed during STARTTLS: no handshake yet", io.EOF, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pqIntolerance(tc.err); got != tc.want {
				t.Errorf("pqIntolerance(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestApplyKeyExchange(t *testing.T) {
	cases := []struct {
		name    string
		state   tls.ConnectionState
		wantKex string
		wantPQ  *bool
	}{
		{"no handshake", tls.ConnectionState{}, "", nil},
		{"TLS 1.3 without a group is unknown", tls.ConnectionState{Version: tls.VersionTLS13}, "", nil},
		{"TLS 1.2 RSA key exchange", tls.ConnectionState{Version: tls.VersionTLS12}, "RSA", ptr(false)},
		{"hybrid", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, "X25519MLKEM768", ptr(true)},
		{"NIST hybrid", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x11eb}, "SecP256r1MLKEM768", ptr(true)},
		{"pure ML-KEM", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x0202}, "MLKEM1024", ptr(true)},
		{"classical", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.CurveP384}, "P-384", ptr(false)},
		{"unknown group", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x7777}, tls.CurveID(0x7777).String(), ptr(false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r Result
			r.applyKeyExchange(tc.state)
			if r.KeyExchange != tc.wantKex {
				t.Errorf("key_exchange = %q, want %q", r.KeyExchange, tc.wantKex)
			}
			switch {
			case tc.wantPQ == nil && r.PostQuantum != nil:
				t.Errorf("post_quantum = %v, want unset", *r.PostQuantum)
			case tc.wantPQ != nil && (r.PostQuantum == nil || *r.PostQuantum != *tc.wantPQ):
				t.Errorf("post_quantum = %v, want %v", r.PostQuantum, *tc.wantPQ)
			}
		})
	}
}

func ptr(b bool) *bool { return &b }

func TestLegacyCipherSuites(t *testing.T) {
	names := map[string]bool{}
	for _, id := range legacyCipherSuites {
		names[tls.CipherSuiteName(id)] = true
	}
	for _, want := range []string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_AES_256_CBC_SHA",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	} {
		if !names[want] {
			t.Errorf("%s should be offered", want)
		}
	}
	for name := range names {
		if strings.Contains(name, "_RC4_") || strings.Contains(name, "_CBC_SHA256") ||
			!strings.Contains(name, "_WITH_") {
			t.Errorf("%s should not be in the list", name)
		}
	}
}

// TestBuildKeepsTheLegacyGODEBUG reads the settings the toolchain compiled in
// from go.mod. If a toolchain drops one of them, or go.mod loses it, the
// checker silently stops seeing some old servers; this makes it loud. It also
// checks that the post-quantum key exchange was not turned off by a go line
// too old for it.
func TestBuildKeepsTheLegacyGODEBUG(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build information in this binary")
	}
	var godebug string
	for _, s := range info.Settings {
		if s.Key == "DefaultGODEBUG" {
			godebug = s.Value
		}
	}
	set := map[string]bool{}
	for _, kv := range strings.Split(godebug, ",") {
		set[kv] = true
	}
	for _, want := range []string{"x509negativeserial=1", "rsa1024min=0", "tlssha1=1"} {
		if !set[want] {
			t.Errorf("DefaultGODEBUG = %q, missing %s (see the godebug block in go.mod)", godebug, want)
		}
	}
	if set["tlsmlkem=0"] {
		t.Errorf("DefaultGODEBUG = %q turns the post-quantum key exchange off", godebug)
	}
}

func TestPostQuantumInTheJSON(t *testing.T) {
	cases := []struct {
		r    Result
		want string
		not  string
	}{
		{Result{KeyExchange: "X25519MLKEM768", PostQuantum: ptr(true)}, `"post_quantum":true`, `"pq_fallback"`},
		{Result{KeyExchange: "X25519", PostQuantum: ptr(false), PQFallback: true}, `"post_quantum":false`, ""},
		{Result{}, "", `"post_quantum"`},
	}
	for _, tc := range cases {
		b, err := json.Marshal(tc.r)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want != "" && !strings.Contains(string(b), tc.want) {
			t.Errorf("%s does not contain %s", b, tc.want)
		}
		if tc.not != "" && strings.Contains(string(b), tc.not) {
			t.Errorf("%s should not contain %s", b, tc.not)
		}
	}
}
