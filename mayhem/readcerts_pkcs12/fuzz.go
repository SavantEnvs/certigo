// Package fuzz drives lib.ReadAsPEM with the explicit PKCS12 format (as `certigo dump --format PKCS12`).
package fuzz

import (
	"bytes"
	"encoding/pem"
	"io"

	"github.com/square/certigo/lib"
)

func Fuzz(data []byte) int {
	password := func(string) string { return "" }
	err := lib.ReadAsPEM([]io.Reader{bytes.NewReader(data)}, "PKCS12", password,
		func(*pem.Block, string) error { return nil })
	if err != nil {
		return -1
	}
	return 0
}
