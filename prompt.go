//go:build darwin

package main

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"unicode"
)

// promptReason is the line the Touch ID dialog shows for one signature: what
// is being signed, with which key, for which caller. macOS shows it after
// "touchid-agent is trying to", so it starts with a verb. The audit record
// keeps the same text as "purpose".
//
// Only facts the agent can stand behind go in: the caller's code-signing
// identity, resolved from the connection's audit token, and what the signed
// data itself says. The process tree, argv and working directory stay out.
// Any process running as the user can fake them, and the dialog has no way
// to mark text as unverified.
func promptReason(data []byte, label string, peer Peer) string {
	return signedWhat(data) + ` with key "` + clean(label) + `", for ` + callerName(peer)
}

// signedWhat reads the signed data. Both forms below are what the signature
// covers, so a caller cannot make the text say one thing and sign another.
func signedWhat(data []byte) string {
	if ns, ok := sshsigNamespace(data); ok {
		switch ns {
		case "git":
			return "sign a git commit or tag"
		case "file":
			return "sign a file"
		default:
			return `sign "` + clean(ns) + `" data`
		}
	}
	if user, ok := userauthUser(data); ok {
		return `log in as "` + clean(user) + `"`
	}
	return "sign data"
}

// callerName names the caller by its code-signing identity. The path's base
// name is shown only next to the identity that vouches for it; a binary that
// nobody vouches for is shown by its full path, since any name can be copied.
func callerName(p Peer) string {
	name := filepath.Base(p.Path)
	switch {
	case p.Path == "":
		return "an unidentified caller"
	case p.ApplePlatform:
		return clean(name) + " (Apple)"
	case p.Signed && p.TeamID != "":
		return clean(name) + " (team " + clean(p.TeamID) + ")"
	default:
		return "unverified " + clean(p.Path)
	}
}

// sshsigNamespace parses an SSHSIG signed-data blob (OpenSSH PROTOCOL.sshsig):
// "SSHSIG" || string namespace || string reserved || string hash_alg || string H(message).
func sshsigNamespace(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, []byte("SSHSIG"))
	if !ok {
		return "", false
	}
	ns, rest, ok := sshString(rest)
	if !ok || len(ns) == 0 {
		return "", false
	}
	for range 3 { // reserved, hash_alg, H(message)
		if _, rest, ok = sshString(rest); !ok {
			return "", false
		}
	}
	return string(ns), len(rest) == 0
}

// userauthUser parses a publickey user-authentication blob (RFC 4252 §7):
// string session_id || byte 50 || string user || string service || string method || ...
// Apple's ssh uses OpenSSH's "publickey-hostbound-v00@openssh.com" method.
func userauthUser(data []byte) (string, bool) {
	_, rest, ok := sshString(data)
	if !ok || len(rest) == 0 || rest[0] != 50 {
		return "", false
	}
	user, rest, ok := sshString(rest[1:])
	if !ok {
		return "", false
	}
	if _, rest, ok = sshString(rest); !ok { // service
		return "", false
	}
	method, _, ok := sshString(rest)
	if !ok || (string(method) != "publickey" && string(method) != "publickey-hostbound-v00@openssh.com") {
		return "", false
	}
	return string(user), true
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// maxPart caps each piece of caller-controlled text in the dialog.
const maxPart = 64

// clean makes caller-controlled text safe to show: no control or format
// characters (newlines, bidi overrides that reorder what the user reads),
// and no more than maxPart characters.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n == maxPart {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
