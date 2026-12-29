// Package fuzz drives lib.VerifyChain: chain verification plus parsing of a stapled OCSP response.
//
// Input: a certificate chain (any format ReadAsX509 accepts), the separator "\n--OCSP--\n", then the
// DER of an OCSP response. The trust anchor is a fixed root (rootPEM) written once to a temp file,
// because VerifyChain only reads roots from a path. The seeds are signed by that root.
package fuzz

import (
	"bytes"
	"crypto/x509"
	"io"
	"os"

	"github.com/square/certigo/lib"
)

const rootPEM = `-----BEGIN CERTIFICATE-----
MIIBfDCCASOgAwIBAgIUSAmOQNvh8U51e4/hjRBPfW4d2V8wCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJRnV6eiBSb290MB4XDTI2MTIyOTEzMTYyN1oXDTM2MTIyNjEz
MTYyN1owFDESMBAGA1UEAwwJRnV6eiBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEKOD3VVzuXNy1fgcL4+6WQf3hF8SVKlOnPzYrHYVKWiRE6VHftc2T6srq
AFjHWykOZrpA5KH1aAtD3MylRUGKPaNTMFEwHQYDVR0OBBYEFCHRWsN8q2HbHxOF
hksHEonR+eckMB8GA1UdIwQYMBaAFCHRWsN8q2HbHxOFhksHEonR+eckMA8GA1Ud
EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgW5wbq63r9RpURnYT/jOtk+3C
vHeaE4OrvNNZMZ1LeukCIDbxlPhVz3CJe2YABKbnx5x78oQO4/I/nnuoWNxaH06v
-----END CERTIFICATE-----
`

var rootPath string

func init() {
	f, err := os.CreateTemp("", "certigo-root-*.pem")
	if err != nil {
		panic(err)
	}
	if _, err := f.WriteString(rootPEM); err != nil {
		panic(err)
	}
	f.Close()
	rootPath = f.Name()
}

var separator = []byte("\n--OCSP--\n")

func Fuzz(data []byte) int {
	chainBytes, staple, found := bytes.Cut(data, separator)
	// Without a staple, VerifyChain fetches OCSP from the leaf's responder over HTTP; a staple is
	// the library's own no-network path (checkOCSP: "Don't retry if stapled"), so require one.
	if !found || len(staple) == 0 {
		return -1
	}
	var certs []*x509.Certificate
	err := lib.ReadAsX509([]io.Reader{bytes.NewReader(chainBytes)}, "", func(string) string { return "" },
		func(c *x509.Certificate, _ string, err error) error {
			if err == nil {
				certs = append(certs, c)
			}
			return nil
		})
	if err != nil || len(certs) == 0 {
		return -1
	}
	_ = lib.VerifyChain(certs, staple, "", rootPath)
	return 0
}
