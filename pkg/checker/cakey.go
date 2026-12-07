package checker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"
)

// P256CADistrustAt is the date from which Chrome intends to stop trusting
// certification authority keys that use ECDSA P-256, and to show a full-page
// interstitial on any site whose certificate chains to one.
//
// Source: "Keeping HTTPS connections safe in Chrome", Chrome Security Team,
// 3 December 2026 — https://blog.google/security/keeping-https-connections-safe-in-chrome/
//
// The post gives the date and nothing else about the mechanism (no Chrome
// version, no platform list), so this is the one fact the check leans on. If
// Google moves the date, this constant is the only thing that has to follow.
var P256CADistrustAt = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// Roles of a certificate inside the reported chain.
const (
	RoleLeaf         = "leaf"
	RoleIntermediate = "intermediate"
	RoleRoot         = "root"
)

// ChainCert is one item of "chain" in report.json: who the certificate belongs
// to and which key it carries. It exists so the dashboard can show *which* CA
// a verdict is about, not just the verdict.
type ChainCert struct {
	Role      string    `json:"role"`
	Subject   string    `json:"subject"`
	Key       string    `json:"key"`
	ExpiresAt time.Time `json:"expires_at"`
}

// applyKeys lists the chain with its keys and runs the Chrome P-256 rule.
//
// The chain listed is the one the verifier built (VerifiedChains[0]), which
// ends at the root from the local trust store — the copy that actually decides
// trust. When there is no verified chain (the diagnostic pass after a failed
// verification) it falls back to what the server sent, and the result already
// carries metadata_insecure to say so.
func (r *Result) applyKeys(state tls.ConnectionState) {
	chain := state.PeerCertificates
	verified := len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0
	if verified {
		chain = state.VerifiedChains[0]
	}
	if len(chain) == 0 {
		return
	}

	r.Chain = make([]ChainCert, 0, len(chain))
	for i, cert := range chain {
		r.Chain = append(r.Chain, ChainCert{
			Role:      chainRole(i, len(chain), cert, verified),
			Subject:   subjectName(cert),
			Key:       keyName(cert),
			ExpiresAt: cert.NotAfter.UTC(),
		})
	}

	ca := p256CA(state)
	affected := ca != nil
	r.P256CA = &affected
	if affected {
		r.P256CASubject = subjectName(ca)
	}
	site := isP256(chain[0])
	r.P256SiteKey = &site
}

// applyP256Policy turns an affected chain into a failure, but only when the
// operator asked for it. By default the check is informational: the chain
// still verifies today, and until the date arrives nothing is broken.
//
// It never downgrades: expired, invalid and error already say something worse
// (or something the operator has to fix first), so only the statuses that
// passed verification are touched. A warning or critical countdown is kept in
// ExpiryStatus rather than lost: the certificate is still running out, and the
// alert has to say so.
func (r *Result) applyP256Policy(opts Options) {
	if !opts.AlertP256CA || r.P256CA == nil || !*r.P256CA || !r.Status.Valid() {
		return
	}
	if r.Status == StatusWarning || r.Status == StatusCritical {
		r.ExpiryStatus = r.Status
	}
	r.Status = StatusInvalid
	r.ErrorKind = KindP256CA
	r.Error = fmt.Sprintf("the chain goes through a CA with an ECDSA P-256 key (%q); "+
		"Chrome intends to stop trusting such CA keys on %s",
		r.P256CASubject, P256CADistrustAt.Format("2006-01-02"))
}

// p256CA returns the first CA certificate with an ECDSA P-256 key, or nil when
// the site is not affected.
//
// With verified chains, the site counts as affected only when EVERY path the
// verifier found goes through such a key. A browser that refuses one path can
// still build another; a server whose only paths all cross a P-256 CA has no
// way out. In practice the issuing intermediate is in every path (it signed
// the leaf), so a P-256 issuer always counts, while a P-256 cross-sign that
// sits next to a P-384 root does not.
//
// Without verified chains there is only what the server sent, and any P-256
// CA in it counts.
func p256CA(state tls.ConnectionState) *x509.Certificate {
	if len(state.VerifiedChains) > 0 {
		var first *x509.Certificate
		for _, chain := range state.VerifiedChains {
			if len(chain) < 2 {
				return nil // the leaf is itself a trust anchor: no CA above it
			}
			ca := firstP256(chain[1:])
			if ca == nil {
				return nil
			}
			if first == nil {
				first = ca
			}
		}
		return first
	}
	if len(state.PeerCertificates) < 2 {
		return nil
	}
	return firstP256(state.PeerCertificates[1:])
}

func firstP256(certs []*x509.Certificate) *x509.Certificate {
	for _, cert := range certs {
		if isP256(cert) {
			return cert
		}
	}
	return nil
}

func isP256(cert *x509.Certificate) bool {
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve != nil && k.Curve.Params().Name == "P-256"
}

// chainRole labels a position in the chain. In a verified chain the last
// certificate is the trust anchor, whatever it looks like; in what the server
// sent, only a self-signed certificate can be a root.
func chainRole(i, n int, cert *x509.Certificate, verified bool) string {
	switch {
	case i == 0:
		return RoleLeaf
	case verified && i == n-1:
		return RoleRoot
	case !verified && bytes.Equal(cert.RawIssuer, cert.RawSubject):
		return RoleRoot
	default:
		return RoleIntermediate
	}
}

// keyName is the human label of a public key: "RSA 2048", "ECDSA P-256",
// "Ed25519". Anything the standard library parses but this switch does not
// know falls back to the library's own name for the algorithm.
func keyName(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N != nil {
			return fmt.Sprintf("RSA %d", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			return "ECDSA " + k.Curve.Params().Name
		}
	case ed25519.PublicKey:
		return "Ed25519"
	}
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return cert.PublicKeyAlgorithm.String()
	}
	return "unknown"
}
