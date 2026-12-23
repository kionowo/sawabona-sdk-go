// Package envelope reads the engine's refusal body, once for every client in
// this module.
//
// The engine answers a refusal as {error, message, status, reason}: message is
// the sentence for a person, reason the stable machine code, and error a
// generic code such as "bad_request". A body that carries no message but a
// sentence in error is still read, error being the sentence.
//
// So the sentence is message first and error only as a fallback, and the code
// is reason only, never error: that field is either prose or a code too generic
// to branch on.
package envelope

import (
	"encoding/json"
	"strings"
)

// Refusal is what a refusal body says: the sentence and the code, each empty
// when the body did not carry it (or was not JSON at all).
type Refusal struct {
	Sentence string
	Reason   string
}

// Read parses body as the engine's refusal envelope. It never fails: a body
// that is not the envelope yields an empty Refusal, and the caller names the
// status instead.
func Read(body []byte) Refusal {
	var env struct {
		Error   any `json:"error"`
		Message any `json:"message"`
		Reason  any `json:"reason"`
	}
	if json.Unmarshal(body, &env) != nil {
		return Refusal{}
	}
	text := func(v any) string { s, _ := v.(string); return strings.TrimSpace(s) }
	sentence := text(env.Message)
	if sentence == "" {
		sentence = text(env.Error)
	}
	return Refusal{Sentence: sentence, Reason: text(env.Reason)}
}
