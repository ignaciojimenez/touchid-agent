//go:build darwin

package main

import (
	"errors"
	"log"
	"path/filepath"
)

// Why a signature was refused, as a stable token for the audit record's
// "reason" field and the agent log.
//
// The SSH agent protocol cannot carry any of this: every refusal reaches the
// client as a bare SSH_AGENT_FAILURE, which OpenSSH prints as "agent refused
// operation" whatever the cause. These tokens are the only way a caller can
// tell "the human cancelled the prompt" from "no prompt was ever shown". The
// README lists them; refusal_test.go fails if one is missing there.
const (
	// The agent would not ask: refused by policy before any prompt.
	reasonCallerDenied    = "caller_denied"     // global caller policy (-allowed-callers)
	reasonKeyCallerDenied = "key_caller_denied" // the key's own -key-callers binding
	reasonRateLimited     = "rate_limited"      // -rate-limit exceeded

	// macOS would not ask: the Secure Enclave or LocalAuthentication
	// refused without showing a prompt.
	reasonMacLocked           = "mac_locked"            // errSecInteractionNotAllowed: screen locked
	reasonSystemAuthRunning   = "system_auth_running"   // LAError -4: a system prompt held Touch ID
	reasonBiometryLockout     = "biometry_lockout"      // LAError -8
	reasonBiometryUnavailable = "biometry_unavailable"  // LAError -6
	reasonBiometryNotEnrolled = "biometry_not_enrolled" // LAError -7
	reasonPasscodeNotSet      = "passcode_not_set"      // LAError -5

	// A prompt was raised and did not complete with a match.
	reasonUserCancelled   = "user_cancelled"   // LAError -2
	reasonPreempted       = "preempted"        // LAError -4: another authentication took over
	reasonSystemCancelled = "system_cancelled" // LAError -4, any other subcode
	reasonInvalidated     = "invalidated"      // LAError -9

	// Anything the agent cannot classify. The audit "error" field carries
	// the raw macOS error.
	reasonSignerError = "signer_error"
	reasonUnknown     = "unknown"
)

// allRefusalReasons is every token above, for the README check.
var allRefusalReasons = []string{
	reasonCallerDenied, reasonKeyCallerDenied, reasonRateLimited,
	reasonMacLocked, reasonSystemAuthRunning, reasonBiometryLockout,
	reasonBiometryUnavailable, reasonBiometryNotEnrolled, reasonPasscodeNotSet,
	reasonUserCancelled, reasonPreempted, reasonSystemCancelled, reasonInvalidated,
	reasonSignerError, reasonUnknown,
}

// refusal attaches a reason token to an error without changing its message.
type refusal struct {
	reason string
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(reason string, err error) error { return &refusal{reason: reason, err: err} }

// refusalReason returns the reason token carried anywhere in err's chain,
// "unknown" for an error that carries none, and "" for nil.
func refusalReason(err error) string {
	if err == nil {
		return ""
	}
	var r *refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return reasonUnknown
}

// refused records a refused signature in the audit log and the agent log,
// and returns err for the caller to hand back to the SSH client.
func (a *Agent) refused(label, purpose string, err error, peer Peer) error {
	a.audit.Sign(label, purpose, false, err, peer)
	caller := "unidentified caller"
	if peer.Path != "" {
		caller = filepath.Base(peer.Path)
	}
	log.Printf("refused signing with key %q for %s (pid %d): reason=%s: %v",
		label, caller, peer.PID, refusalReason(err), err)
	return err
}
