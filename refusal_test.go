//go:build darwin

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Real macOS error strings, as CryptoKit reports them (see
// TestClassifySignErrorHandlesRealCryptoKitErrors).
const (
	errLockedMac   = `Error Domain=NSOSStatusErrorDomain Code=-25308 "<sepk:p256(u) kid=b46afd2923f5a668>: unable to sign digest" UserInfo={AKSError=-536870174}`
	errUserCancel  = `Error Domain=com.apple.LocalAuthentication Code=-2 "Canceled by user." UserInfo={BiometryType=1}`
	errPreempted   = `Error Domain=com.apple.LocalAuthentication Code=-4 "Canceled by another authentication." UserInfo={Subcode=34}`
	errSystemAuth  = `Error Domain=com.apple.LocalAuthentication Code=-4 "System authentication is running." UserInfo={BiometryType=1}`
	errInvalidated = `Error Domain=com.apple.LocalAuthentication Code=-9 "Invalidated by client." UserInfo={}`
)

// signOnce runs one signature through signFor against a fresh audit log and
// returns the error and the single audit record it wrote.
func signOnce(t *testing.T, a *Agent, k *Key, peer Peer) (map[string]any, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	audit, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	a.audit = audit
	pub, err := ssh.NewPublicKey(k.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("refusal probe"))
	_, signErr := a.signFor(pub, digest[:], peer)
	audit.Close()

	lines := readLines(t, path)
	if len(lines) == 0 {
		t.Fatal("no audit record written")
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatal(err)
	}
	return rec, signErr
}

func failingKey(t *testing.T, store *MockKeyStore, msg string) *Key {
	t.Helper()
	k, err := store.Generate("ssh", true)
	if err != nil {
		t.Fatal(err)
	}
	k.signFn = func(string, []byte, string) ([]byte, error) { return nil, errors.New(msg) }
	return k
}

// Every refusal reaches the SSH client as the same "agent refused operation".
// The audit record is the one place a caller can tell a cancelled prompt from
// one that was never shown, so each path must name its own reason.
func TestRefusalReasonIsRecordedInAudit(t *testing.T) {
	cases := []struct {
		name   string
		macErr string
		want   string
	}{
		{"screen locked: no prompt possible", errLockedMac, reasonMacLocked},
		{"prompt cancelled", errUserCancel, reasonUserCancelled},
		{"prompt taken over", errPreempted, reasonPreempted},
		{"system prompt held Touch ID", errSystemAuth, reasonSystemAuthRunning},
		{"prompt invalidated", errInvalidated, reasonInvalidated},
		{"unclassified error", "some new CryptoKit failure", reasonUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMockKeyStore()
			k := failingKey(t, store, tc.macErr)
			rec, err := signOnce(t, testAgent(store), k, Peer{PID: 4242})
			if err == nil {
				t.Fatal("expected a refusal")
			}
			if rec["success"] != false {
				t.Errorf("success = %v, want false", rec["success"])
			}
			if rec["reason"] != tc.want {
				t.Errorf("reason = %v, want %q (error: %v)", rec["reason"], tc.want, rec["error"])
			}
		})
	}
}

func TestRefusalReasonForPolicyRejections(t *testing.T) {
	t.Run("caller not in allowlist", func(t *testing.T) {
		store := NewMockKeyStore()
		k, _ := store.Generate("ssh", true)
		a := testAgent(store)
		a.policy = NewPeerPolicy(true, 0, nil)
		rec, _ := signOnce(t, a, k, Peer{PID: 4242, Path: "/opt/homebrew/bin/ssh"})
		if rec["reason"] != reasonCallerDenied {
			t.Errorf("reason = %v, want %q", rec["reason"], reasonCallerDenied)
		}
	})
	t.Run("caller not bound to this key", func(t *testing.T) {
		store := NewMockKeyStore()
		k, _ := store.Generate("ssh", true, CallerRule{rulePath, "/usr/bin/ssh"})
		rec, _ := signOnce(t, testAgent(store), k, Peer{PID: 4242, Path: "/opt/homebrew/bin/ssh"})
		if rec["reason"] != reasonKeyCallerDenied {
			t.Errorf("reason = %v, want %q", rec["reason"], reasonKeyCallerDenied)
		}
	})
	t.Run("rate limit", func(t *testing.T) {
		store := NewMockKeyStore()
		k, _ := store.Generate("ssh", true)
		a := testAgent(store)
		a.policy = NewPeerPolicy(false, 1, nil)
		if _, err := signOnce(t, a, k, Peer{}); err != nil {
			t.Fatalf("first signature inside the limit failed: %v", err)
		}
		rec, _ := signOnce(t, a, k, Peer{})
		if rec["reason"] != reasonRateLimited {
			t.Errorf("reason = %v, want %q", rec["reason"], reasonRateLimited)
		}
	})
}

func TestSuccessRecordHasNoReason(t *testing.T) {
	store := NewMockKeyStore()
	k, _ := store.Generate("ssh", true)
	rec, err := signOnce(t, testAgent(store), k, Peer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rec["reason"]; ok {
		t.Errorf("success record carries reason %v", rec["reason"])
	}
}

// A failure written without a classified error still names a reason, so a
// script reading success=false never finds the field missing.
func TestAuditFailureWithoutReasonReadsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, _ := NewAuditLogger(path)
	a.Sign("ssh", "", false, errors.New("plain"), Peer{})
	a.Close()
	var rec map[string]any
	json.Unmarshal([]byte(readLines(t, path)[0]), &rec)
	if rec["reason"] != reasonUnknown {
		t.Errorf("reason = %v, want %q", rec["reason"], reasonUnknown)
	}
}

// The reason must not change the message a person reads.
func TestRefusalKeepsTheMessage(t *testing.T) {
	inner := errors.New("touch ID authentication was cancelled")
	err := refuse(reasonUserCancelled, inner)
	if err.Error() != inner.Error() {
		t.Errorf("message changed: %q", err.Error())
	}
	if !errors.Is(err, inner) {
		t.Error("refusal does not unwrap to its error")
	}
}

// Refusals were previously silent in the agent log; the audit log was the
// only trace. One line per refusal, with the reason, makes `tail` enough.
func TestRefusalIsLoggedWithReason(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	store := NewMockKeyStore()
	k := failingKey(t, store, errLockedMac)
	signOnce(t, testAgent(store), k, Peer{PID: 4242, Path: "/usr/bin/ssh-keygen"})

	got := buf.String()
	for _, want := range []string{"refused signing", `"ssh"`, "ssh-keygen", "pid 4242", "reason=" + reasonMacLocked} {
		if !strings.Contains(got, want) {
			t.Errorf("log line missing %q:\n%s", want, got)
		}
	}
}

// The README is where a caller learns what each reason means. A token that is
// emitted but not documented there is a refusal nobody can act on.
func TestEveryRefusalReasonIsDocumented(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range allRefusalReasons {
		if !bytes.Contains(readme, []byte("`"+r+"`")) {
			t.Errorf("reason %q is not documented in README.md", r)
		}
	}
}
