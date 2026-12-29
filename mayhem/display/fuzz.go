// Package fuzz drives certigo's certificate renderers (text and JSON, incl. extensions and SCTs)
// on a certificate that Go's x509 parser accepted.
package fuzz

import (
	"crypto/x509"

	"github.com/square/certigo/lib"
)

func Fuzz(data []byte) int {
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return -1
	}
	_ = lib.EncodeX509ToText(cert, 80, true)
	_ = lib.EncodeX509ToJSON(cert)
	_ = lib.EncodeX509ToPEM(cert, nil)
	return 0
}
