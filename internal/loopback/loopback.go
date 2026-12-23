// Package loopback answers one question for every client in this module: does
// a URL's host name this machine?
//
// It lives apart from both callers because they must not depend on each other.
// The licence client binds the proof kernel through cgo; the billing client
// runs on an ISV's server and has no use for the kernel, so importing the
// licence package from it would make every backend link a native library it
// never calls. One rule, written once, keeps the two answering alike.
package loopback

import (
	"net"
	"strings"
)

// hosts are the names that are this machine without asking a resolver.
var hosts = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}

// IsHost reports whether host — a URL's Hostname(), brackets already removed —
// is a loopback address.
//
// A name is loopback only when it is the literal "localhost": net.ParseIP
// resolves nothing, so a name whose zone answers 127.0.0.1 is refused. The
// policy must not depend on an answer somebody else controls, which can change
// between this check and the connection.
func IsHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if hosts[h] {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
