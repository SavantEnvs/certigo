// Package fuzz drives certigo's main input path: lib.ReadAsX509 / lib.ReadAsPEM with the
// format guessed from the content (format ""), the way `certigo dump` reads stdin.
package fuzz

import (
	"bytes"
	"crypto/x509"
	"io"

	"github.com/square/certigo/lib"
)

func Fuzz(data []byte) int {
	password := func(string) string { return "" }
	err := lib.ReadAsX509([]io.Reader{bytes.NewReader(data)}, "", password,
		func(*x509.Certificate, string, error) error { return nil })
	if err != nil {
		return -1
	}
	return 0
}
