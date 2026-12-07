package checker

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

// node is a certificate together with the key that signs on its behalf.
type node struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// issue builds a certificate for name with a fresh key on curve. A nil parent
// makes it a self-signed root; isCA marks the ones allowed to sign below.
func issue(t *testing.T, name string, curve elliptic.Curve, parent *node, isCA bool, now time.Time) *node {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("could not generate the key for %s: %v", name, err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(200 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCA {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{name}
	}

	signerCert, signerKey := template, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("could not create %s: %v", name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("could not re-read %s: %v", name, err)
	}
	return &node{cert: cert, key: key}
}

func certs(nodes ...*node) []*x509.Certificate {
	out := make([]*x509.Certificate, len(nodes))
	for i, n := range nodes {
		out[i] = n.cert
	}
	return out
}

func TestKeyName(t *testing.T) {
	ecKey := func(curve elliptic.Curve) *ecdsa.PublicKey {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &k.PublicKey
	}
	// Only the modulus length matters to the label, so the RSA keys are built
	// rather than generated: a real 4096-bit key would cost the suite seconds.
	rsaKey := func(bits int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		cert *x509.Certificate
		want string
	}{
		{&x509.Certificate{PublicKey: rsaKey(2048)}, "RSA 2048"},
		{&x509.Certificate{PublicKey: rsaKey(4096)}, "RSA 4096"},
		{&x509.Certificate{PublicKey: ecKey(elliptic.P256())}, "ECDSA P-256"},
		{&x509.Certificate{PublicKey: ecKey(elliptic.P384())}, "ECDSA P-384"},
		{&x509.Certificate{PublicKey: ecKey(elliptic.P521())}, "ECDSA P-521"},
		{&x509.Certificate{PublicKey: edKey}, "Ed25519"},
		{&x509.Certificate{PublicKeyAlgorithm: x509.DSA}, "DSA"},
		{&x509.Certificate{}, "unknown"},
	}
	for _, c := range cases {
		if got := keyName(c.cert); got != c.want {
			t.Errorf("keyName = %q, want %q", got, c.want)
		}
	}
}

// TestP256CARule covers the Chrome rule: a site is affected when its chain
// goes through a CA whose key is ECDSA P-256 — the CA's key, not the site's.
func TestP256CARule(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	p256, p384 := elliptic.P256(), elliptic.P384()

	root384 := issue(t, "Root P-384", p384, nil, true, now)
	root256 := issue(t, "Root P-256", p256, nil, true, now)
	int384 := issue(t, "Intermediate P-384", p384, root384, true, now)
	int256 := issue(t, "Intermediate P-256", p256, root384, true, now)
	under256Root := issue(t, "Intermediate under a P-256 root", p384, root256, true, now)

	leafP384 := issue(t, "p384.example.test", p384, int384, false, now)
	leafP256 := issue(t, "p256.example.test", p256, int384, false, now)
	leafUnder256 := issue(t, "issued.example.test", p384, int256, false, now)
	leafUnderRoot256 := issue(t, "root.example.test", p384, under256Root, false, now)

	cases := []struct {
		name        string
		state       tls.ConnectionState
		wantP256    bool
		wantSubject string
		wantRoles   []string
		wantKeys    []string
	}{
		{
			name: "P-384 all the way",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafP384, int384),
				VerifiedChains:   [][]*x509.Certificate{certs(leafP384, int384, root384)},
			},
			wantRoles: []string{RoleLeaf, RoleIntermediate, RoleRoot},
			wantKeys:  []string{"ECDSA P-384", "ECDSA P-384", "ECDSA P-384"},
		},
		{
			// The rule is about CA keys. Google recommends moving the site's
			// own key off P-256 too, but that is advice, not the distrust.
			name: "a P-256 leaf under P-384 CAs is not affected",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafP256, int384),
				VerifiedChains:   [][]*x509.Certificate{certs(leafP256, int384, root384)},
			},
			wantKeys: []string{"ECDSA P-256", "ECDSA P-384", "ECDSA P-384"},
		},
		{
			name: "the issuing intermediate is P-256",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafUnder256, int256),
				VerifiedChains:   [][]*x509.Certificate{certs(leafUnder256, int256, root384)},
			},
			wantP256:    true,
			wantSubject: "Intermediate P-256",
		},
		{
			name: "the root is P-256",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafUnderRoot256, under256Root),
				VerifiedChains:   [][]*x509.Certificate{certs(leafUnderRoot256, under256Root, root256)},
			},
			wantP256:    true,
			wantSubject: "Root P-256",
			wantRoles:   []string{RoleLeaf, RoleIntermediate, RoleRoot},
		},
		{
			// A browser that refuses the P-256 path still has the other one.
			name: "only one of two paths crosses a P-256 key",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafUnderRoot256, under256Root),
				VerifiedChains: [][]*x509.Certificate{
					certs(leafUnderRoot256, under256Root, root256),
					certs(leafP384, int384, root384),
				},
			},
		},
		{
			name: "every path crosses a P-256 key",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafUnder256, int256),
				VerifiedChains: [][]*x509.Certificate{
					certs(leafUnder256, int256, root384),
					certs(leafUnder256, int256, root256),
				},
			},
			wantP256:    true,
			wantSubject: "Intermediate P-256",
		},
		{
			// The diagnostic pass after a failed verification has no
			// verified chain: what the server sent is all there is.
			name: "unverified: what the server sent",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafUnder256, int256),
			},
			wantP256:    true,
			wantSubject: "Intermediate P-256",
			wantRoles:   []string{RoleLeaf, RoleIntermediate},
		},
		{
			name: "unverified: a root the server sent keeps its role",
			state: tls.ConnectionState{
				PeerCertificates: certs(leafP384, int384, root384),
			},
			wantRoles: []string{RoleLeaf, RoleIntermediate, RoleRoot},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.state.Version = tls.VersionTLS13
			var r Result
			r.applyCertificate(c.state, testOptions(now))

			if r.P256CA == nil {
				t.Fatal("p256_ca should be set whenever there is a certificate")
			}
			if *r.P256CA != c.wantP256 {
				t.Errorf("p256_ca = %v, want %v", *r.P256CA, c.wantP256)
			}
			if r.P256CASubject != c.wantSubject {
				t.Errorf("p256_ca_subject = %q, want %q", r.P256CASubject, c.wantSubject)
			}
			// Informational by default: nothing about the status moves.
			if r.Status != StatusOK || r.ErrorKind != "" {
				t.Errorf("status = %q/%q, want ok with no error kind", r.Status, r.ErrorKind)
			}

			if c.wantRoles != nil {
				var roles []string
				for _, cc := range r.Chain {
					roles = append(roles, cc.Role)
				}
				if strings.Join(roles, ",") != strings.Join(c.wantRoles, ",") {
					t.Errorf("roles = %v, want %v", roles, c.wantRoles)
				}
			}
			if c.wantKeys != nil {
				var keys []string
				for _, cc := range r.Chain {
					keys = append(keys, cc.Key)
				}
				if strings.Join(keys, ",") != strings.Join(c.wantKeys, ",") {
					t.Errorf("keys = %v, want %v", keys, c.wantKeys)
				}
			}
		})
	}
}

// TestP256CAPolicy covers the opt-in: with AlertP256CA the affected chain
// becomes a failure, without it nothing but the flag changes.
func TestP256CAPolicy(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	root := issue(t, "Root P-384", elliptic.P384(), nil, true, now)
	ca := issue(t, "Example ECC CA", elliptic.P256(), root, true, now)
	leaf := issue(t, "example.test", elliptic.P384(), ca, false, now)
	safeCA := issue(t, "Example P-384 CA", elliptic.P384(), root, true, now)
	safeLeaf := issue(t, "safe.example.test", elliptic.P384(), safeCA, false, now)

	affected := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: certs(leaf, ca),
		VerifiedChains:   [][]*x509.Certificate{certs(leaf, ca, root)},
	}
	clean := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: certs(safeLeaf, safeCA),
		VerifiedChains:   [][]*x509.Certificate{certs(safeLeaf, safeCA, root)},
	}

	t.Run("off by default", func(t *testing.T) {
		var r Result
		r.applyCertificate(affected, testOptions(now))
		if r.Status != StatusOK || r.ErrorKind != "" || r.Error != "" {
			t.Errorf("status = %q/%q/%q, want a plain ok", r.Status, r.ErrorKind, r.Error)
		}
	})

	t.Run("on: the affected chain fails", func(t *testing.T) {
		opts := testOptions(now)
		opts.AlertP256CA = true
		var r Result
		r.applyCertificate(affected, opts)
		if r.Status != StatusInvalid || r.ErrorKind != KindP256CA {
			t.Fatalf("status = %q/%q, want invalid/p256_ca", r.Status, r.ErrorKind)
		}
		if r.Status.Valid() {
			t.Error("an opted-in P-256 failure must not count as valid")
		}
		// Nothing was running out, so there is no countdown to keep.
		if r.ExpiryStatus != "" || r.HasCountdown() {
			t.Errorf("expiry_status = %q, has countdown = %v; want neither", r.ExpiryStatus, r.HasCountdown())
		}
		for _, want := range []string{"Example ECC CA", "2027-03-15"} {
			if !strings.Contains(r.Error, want) {
				t.Errorf("error %q should mention %q", r.Error, want)
			}
		}
		// The countdown is still the leaf's: the policy changes the verdict,
		// not what the certificate says about itself.
		if r.DaysRemaining != 200 {
			t.Errorf("days_remaining = %d, want 200", r.DaysRemaining)
		}
	})

	t.Run("on: a clean chain stays ok", func(t *testing.T) {
		opts := testOptions(now)
		opts.AlertP256CA = true
		var r Result
		r.applyCertificate(clean, opts)
		if r.Status != StatusOK {
			t.Errorf("status = %q, want ok", r.Status)
		}
	})

	t.Run("on: it outranks an expiry countdown", func(t *testing.T) {
		opts := testOptions(now.Add(196 * 24 * time.Hour)) // 4 days left: critical
		opts.AlertP256CA = true
		var r Result
		r.applyCertificate(affected, opts)
		if r.Status != StatusInvalid {
			t.Errorf("status = %q, want invalid (worse than critical)", r.Status)
		}
		// The countdown it replaced is kept, so the alert can still say the
		// certificate is about to expire and the reminders keep coming.
		if r.ExpiryStatus != StatusCritical {
			t.Errorf("expiry_status = %q, want critical", r.ExpiryStatus)
		}
		if !r.HasCountdown() {
			t.Error("a P-256 failure over an expiring certificate must keep its countdown")
		}
	})

	t.Run("on: a warning countdown is kept too", func(t *testing.T) {
		opts := testOptions(now.Add(188 * 24 * time.Hour)) // 12 days left: warning
		opts.AlertP256CA = true
		var r Result
		r.applyCertificate(affected, opts)
		if r.Status != StatusInvalid || r.ExpiryStatus != StatusWarning {
			t.Errorf("status = %q, expiry_status = %q; want invalid/warning", r.Status, r.ExpiryStatus)
		}
	})

	t.Run("on: a failure already worse is left alone", func(t *testing.T) {
		opts := testOptions(now)
		opts.AlertP256CA = true
		r := Result{Status: StatusExpired, ErrorKind: KindExpired}
		r.applyKeys(affected)
		r.applyP256Policy(opts)
		if r.Status != StatusExpired || r.ErrorKind != KindExpired {
			t.Errorf("status = %q/%q, want expired/expired untouched", r.Status, r.ErrorKind)
		}
	})
}

// TestP256CAInTheJSON pins the three states of the field: true, false, and
// absent when there was no certificate to look at.
func TestP256CAInTheJSON(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		r    Result
		want string
	}{
		{Result{P256CA: &yes, P256CASubject: "X"}, `"p256_ca":true`},
		{Result{P256CA: &no}, `"p256_ca":false`},
	}
	for _, c := range cases {
		out, err := json.Marshal(c.r)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), c.want) {
			t.Errorf("JSON %s should contain %s", out, c.want)
		}
	}

	out, err := json.Marshal(Result{Status: StatusError})
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"p256_ca"`, `"p256_site_key"`, `"chain"`} {
		if strings.Contains(string(out), absent) {
			t.Errorf("JSON %s should not contain %s with no certificate", out, absent)
		}
	}
}

// TestP256SiteKey: the site's own key is reported apart from the CA rule, so
// a P-256 leaf under a P-384 CA is "not vulnerable" and still visible.
func TestP256SiteKey(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	root := issue(t, "Root P-384", elliptic.P384(), nil, true, now)
	ca384 := issue(t, "CA P-384", elliptic.P384(), root, true, now)
	ca256 := issue(t, "CA P-256", elliptic.P256(), root, true, now)
	cases := []struct {
		name     string
		chain    []*node
		wantCA   bool
		wantSite bool
	}{
		{"site key P-256 under a P-384 CA", []*node{issue(t, "a.example.test", elliptic.P256(), ca384, false, now), ca384, root}, false, true},
		{"everything P-384", []*node{issue(t, "b.example.test", elliptic.P384(), ca384, false, now), ca384, root}, false, false},
		{"P-256 CA and site key", []*node{issue(t, "c.example.test", elliptic.P256(), ca256, false, now), ca256, root}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := certs(tc.chain...)
			var r Result
			r.applyKeys(tls.ConnectionState{PeerCertificates: chain, VerifiedChains: [][]*x509.Certificate{chain}})
			if r.P256CA == nil || *r.P256CA != tc.wantCA {
				t.Errorf("p256_ca = %v, want %v", r.P256CA, tc.wantCA)
			}
			if r.P256SiteKey == nil || *r.P256SiteKey != tc.wantSite {
				t.Errorf("p256_site_key = %v, want %v", r.P256SiteKey, tc.wantSite)
			}
		})
	}
}
