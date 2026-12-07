package checker

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
)

// Post-quantum key exchange.
//
// What is measured is the key exchange the handshake settled on, the part that
// protects a recorded session from being decrypted later by a quantum
// computer ("harvest now, decrypt later"). The certificate, which proves who
// the server is, is a different question: post-quantum certificates are not in
// the public web yet, and nothing here claims otherwise.
//
// The client offers what Chrome offers: the hybrid X25519MLKEM768 first, then
// the classical groups. Go does that by default since 1.24, as long as go.mod
// says so, which is one reason go.mod asks for 1.25 (the other is
// ConnectionState.CurveID, which only exists from 1.25).

// Code points from the IANA "TLS Supported Groups" registry. Only
// X25519MLKEM768 has a constant in Go 1.25; the others are spelled out so a
// server that picks one of them is still named, and still counts.
const (
	groupSecP256r1MLKEM768  tls.CurveID = 0x11eb
	groupSecP384r1MLKEM1024 tls.CurveID = 0x11ed
	groupMLKEM512           tls.CurveID = 0x0200
	groupMLKEM768           tls.CurveID = 0x0201
	groupMLKEM1024          tls.CurveID = 0x0202
)

var groupNames = map[tls.CurveID]string{
	tls.X25519:              "X25519",
	tls.CurveP256:           "P-256",
	tls.CurveP384:           "P-384",
	tls.CurveP521:           "P-521",
	tls.X25519MLKEM768:      "X25519MLKEM768",
	groupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	groupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	groupMLKEM512:           "MLKEM512",
	groupMLKEM768:           "MLKEM768",
	groupMLKEM1024:          "MLKEM1024",
}

// postQuantumGroups are the key exchanges built on ML-KEM (FIPS 203), hybrid
// or pure. Anything else, X25519 included, falls to a quantum computer.
var postQuantumGroups = map[tls.CurveID]bool{
	tls.X25519MLKEM768:      true,
	groupSecP256r1MLKEM768:  true,
	groupSecP384r1MLKEM1024: true,
	groupMLKEM512:           true,
	groupMLKEM768:           true,
	groupMLKEM1024:          true,
}

// classicalGroups is what the client offers once ML-KEM is withdrawn.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// applyKeyExchange records the negotiated key exchange and whether it is
// post-quantum.
func (r *Result) applyKeyExchange(state tls.ConnectionState) {
	if state.Version == 0 {
		return // no handshake to speak of
	}
	if state.CurveID == 0 {
		if state.Version >= tls.VersionTLS13 {
			return // TLS 1.3 always negotiates a group; zero means unknown
		}
		// TLS 1.2 with RSA key exchange: no group at all, and nothing that
		// survives a quantum computer either.
		r.KeyExchange = "RSA"
	} else {
		r.KeyExchange = groupName(state.CurveID)
	}
	pq := postQuantumGroups[state.CurveID]
	r.PostQuantum = &pq
}

func groupName(id tls.CurveID) string {
	if name, ok := groupNames[id]; ok {
		return name
	}
	return id.String()
}

// handshakeError marks a failure of the TLS handshake proper: TCP connected
// and any STARTTLS dialogue went through, then the handshake itself failed.
// It wraps the error unchanged, so classify sees through it.
type handshakeError struct{ err error }

func (e *handshakeError) Error() string { return e.err.Error() }
func (e *handshakeError) Unwrap() error { return e.err }

// pqIntolerance reports whether err looks like a server, or something in front
// of it, that cannot take the larger post-quantum ClientHello. The ML-KEM key
// share adds about a kilobyte, and the ClientHello no longer fits in one
// packet: broken implementations reset, close or hang right there, and some
// answer with an alert. Chrome met all of these when it turned the hybrid on.
//
// It only fires on failures of the handshake itself: a refused connection or
// a dead host has nothing to do with what the ClientHello carried.
func pqIntolerance(err error) bool {
	var hs *handshakeError
	if !errors.As(err, &hs) {
		return false
	}
	if classify(err).retryable { // reset, EOF, timeout
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "remote error" &&
		strings.Contains(opErr.Error(), "tls:")
}

// settlePQ is called with a state obtained WITHOUT ML-KEM, after a handshake
// that offered it died. One more try with ML-KEM tells the two cases apart: if
// it works, the first failure was a blip and the post-quantum result stands;
// if it dies the same way again, the server cannot take a post-quantum
// ClientHello and fallback is true. Anything else keeps what worked and claims
// nothing.
func settlePQ(ctx context.Context, target Target, opts Options, insecure bool,
	classic tls.ConnectionState) (state tls.ConnectionState, fallback bool) {

	if ctx.Err() != nil {
		return classic, false
	}
	st, err := dial(ctx, target, opts, insecure, true)
	switch {
	case err == nil:
		return st, false
	case ctx.Err() == nil && pqIntolerance(err):
		return classic, true
	default:
		return classic, false
	}
}

// legacyCipherSuites is the TLS 1.0–1.2 suite list the client offers. Go
// stopped offering RSA key exchange (1.22) and 3DES (1.23) by default, and
// Go 1.27 removed the settings that brought them back; asking for them
// explicitly is the one way left. A monitor needs them: an old server that
// speaks nothing else would otherwise turn into a "protocol error" with no
// certificate to show. RC4 and the CBC-SHA256 suites stay out, as they were
// before. TLS 1.3 suites are not configurable and are left to Go.
var legacyCipherSuites = func() []uint16 {
	var ids []uint16
	add := func(suites []*tls.CipherSuite, keep func(name string) bool) {
		for _, s := range suites {
			if !keep(s.Name) {
				continue
			}
			for _, v := range s.SupportedVersions {
				if v < tls.VersionTLS13 {
					ids = append(ids, s.ID)
					break
				}
			}
		}
	}
	add(tls.CipherSuites(), func(string) bool { return true })
	add(tls.InsecureCipherSuites(), func(name string) bool {
		return !strings.Contains(name, "_RC4_") && !strings.Contains(name, "_CBC_SHA256")
	})
	return ids
}()
