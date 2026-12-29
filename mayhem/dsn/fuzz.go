// Package fuzz drives the vendored MySQL DSN and PostgreSQL URL parsers used by `certigo connect`.
package fuzz

import (
	"github.com/square/certigo/starttls/mysql"
	pq "github.com/square/certigo/starttls/psql"
)

func Fuzz(data []byte) int {
	s := string(data)
	_, err1 := mysql.ParseDSN(s)
	_, err2 := pq.ParseURL(s)
	if err1 != nil && err2 != nil {
		return -1
	}
	return 0
}
