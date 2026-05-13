// Package hostutil holds the host-string normalization shared between
// service matching (where Host is the lookup key) and CA leaf minting
// (where the SNI / CONNECT host drives the SAN). Two callers, identical
// semantics — keeping the logic in one place removes the comment in
// match.go that flagged the prior duplication.
package hostutil

import (
	"net"
	"strings"
)

// Canonicalize strips any :port, lowercases, and trims a trailing dot.
// Returns "" for unusable input. SNI server-names and HTTP Host headers
// are typically already in canonical form, but normalizing both ends
// (the manifest's Host and the request's Host) is defense in depth.
func Canonicalize(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}
