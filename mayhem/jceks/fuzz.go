// Package fuzz drives the JCEKS/JKS keystore parser and its getters.
package fuzz

import (
	"bytes"

	"github.com/square/certigo/jceks"
)

func Fuzz(data []byte) int {
	ks, err := jceks.LoadFromReader(bytes.NewReader(data), []byte("password"))
	if err != nil {
		return -1
	}
	for _, alias := range ks.ListCerts() {
		_, _ = ks.GetCert(alias)
	}
	for _, alias := range ks.ListPrivateKeys() {
		_, _, _ = ks.GetPrivateKeyAndCerts(alias, []byte("password"))
	}
	_ = ks.String()
	return 0
}
