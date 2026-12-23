// Package environment answers, once for every client in this module, whether
// the process says it runs in production.
//
// It lives apart for the reason internal/loopback does: the licence client and
// the billing client must not import each other, and one reading, written
// once, keeps them answering alike.
//
// SAWABONA_ENVIRONMENT is the only variable read. ENVIRONMENT and NODE_ENV
// belong to the host application and mean nothing here: a variable the SDK
// shares with the application can be set for the application's reasons and
// silently change what the licence client accepts.
package environment

import (
	"os"
	"strings"
)

// Variable is the one environment variable this module reads.
const Variable = "SAWABONA_ENVIRONMENT"

// names are the values of Variable that mean "not a developer's machine".
// Every development opt-in is refused under any of them.
var names = map[string]bool{"production": true, "prod": true, "staging": true}

// Production reports whether SAWABONA_ENVIRONMENT, trimmed and lower-cased, is
// production, prod or staging. Unset or empty is not production.
func Production() bool {
	return names[strings.ToLower(strings.TrimSpace(os.Getenv(Variable)))]
}
