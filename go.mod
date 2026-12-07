module github.com/dbaio/sslscout

go 1.25.0

// SSLScout is a monitor: it has to keep seeing the old servers a stricter
// client would refuse to talk to. The go line above sets the GODEBUG defaults
// to those of Go 1.25, and these lines bring back the older behaviour where it
// matters for reading a certificate. None of them weakens what "valid" means
// for a modern chain; they only stop the checker from going blind on an old
// one. See https://go.dev/doc/godebug for each setting.
//
// The RSA key exchange and 3DES cipher suites are NOT here on purpose: their
// settings (tlsrsakex, tls3des) are gone in Go 1.27, and listing a removed
// setting breaks the build. pkg/checker asks for those suites explicitly.
godebug (
	// Go 1.23 rejects certificates with a negative serial number, which some
	// old internal CAs issued. Without this they could not even be parsed.
	x509negativeserial=1
	// Go 1.24 rejects RSA keys under 1024 bits.
	rsa1024min=0
	// Go 1.25 refuses SHA-1 signatures in the TLS 1.2 handshake (RFC 9155).
	tlssha1=1
)
