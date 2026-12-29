// Package fuzz drives the PKCS#7 SignedData parser.
package fuzz

import "github.com/square/certigo/pkcs7"

func Fuzz(data []byte) int {
	_, err1 := pkcs7.ParseSignedData(data)
	_, err2 := pkcs7.ExtractCertificates(data)
	if err1 != nil && err2 != nil {
		return -1
	}
	return 0
}
