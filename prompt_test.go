//go:build darwin

package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func sshStr(s string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(s)))
	return append(b, s...)
}

func sshsigBlob(ns string) []byte {
	b := []byte("SSHSIG")
	for _, s := range []string{ns, "", "sha512", strings.Repeat("h", 64)} {
		b = append(b, sshStr(s)...)
	}
	return b
}

func userauthBlob(user, method string) []byte {
	b := sshStr(strings.Repeat("s", 32)) // session id
	b = append(b, 50)
	for _, s := range []string{user, "ssh-connection", method} {
		b = append(b, sshStr(s)...)
	}
	b = append(b, 1)
	return append(b, sshStr("ecdsa-sha2-nistp256")...)
}

var keygenPeer = Peer{Path: "/usr/bin/ssh-keygen", Signed: true, ApplePlatform: true, AppleAnchored: true}

func TestPromptReason(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		peer Peer
		want string
	}{
		{"git commit signing", sshsigBlob("git"), keygenPeer,
			`sign a git commit or tag with key "sign", for ssh-keygen (Apple)`},
		{"file signing", sshsigBlob("file"), keygenPeer,
			`sign a file with key "sign", for ssh-keygen (Apple)`},
		{"other namespace", sshsigBlob("ci@example.com"), keygenPeer,
			`sign "ci@example.com" data with key "sign", for ssh-keygen (Apple)`},
		{"ssh login, Apple's hostbound method", userauthBlob("git", "publickey-hostbound-v00@openssh.com"),
			Peer{Path: "/usr/bin/ssh", Signed: true, ApplePlatform: true},
			`log in as "git" with key "sign", for ssh (Apple)`},
		{"ssh login, plain publickey", userauthBlob("deploy", "publickey"),
			Peer{Path: "/opt/homebrew/bin/ssh", Signed: true, TeamID: "ABCDE12345"},
			`log in as "deploy" with key "sign", for ssh (team ABCDE12345)`},
		{"unrecognised data", []byte("opaque"), Peer{Path: "/tmp/x/ssh", Signed: false},
			`sign data with key "sign", for unverified /tmp/x/ssh`},
		{"ad-hoc signed caller", sshsigBlob("git"), Peer{Path: "/Users/me/bin/git-helper", Signed: true},
			`sign a git commit or tag with key "sign", for unverified /Users/me/bin/git-helper`},
		{"no caller identity", sshsigBlob("git"), Peer{},
			`sign a git commit or tag with key "sign", for an unidentified caller`},
		{"truncated SSHSIG", sshsigBlob("git")[:12], keygenPeer,
			`sign data with key "sign", for ssh-keygen (Apple)`},
		{"userauth with another method", userauthBlob("git", "password"), keygenPeer,
			`sign data with key "sign", for ssh-keygen (Apple)`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := promptReason(tc.data, "sign", tc.peer); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// A caller picks the namespace and the remote user, and a binary can have
// any name. None of it may reorder or break the line the user reads.
func TestPromptReasonCleansCallerText(t *testing.T) {
	got := promptReason(sshsigBlob("git\u202eelif\n"), "k\x00ey", Peer{Path: "/tmp/a\nb\u200bc"})
	want := `sign "gitelif" data with key "key", for unverified /tmp/abc`
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	long := signedWhat(sshsigBlob(strings.Repeat("n", 500)))
	if n := len([]rune(long)); n > len(`sign "" data`)+maxPart+1 {
		t.Errorf("namespace not capped: %d runes", n)
	}
}

// The dialog text reaches the key, and the audit record keeps it, on
// success and on refusal alike.
func TestSignForPassesReasonAndRecordsPurpose(t *testing.T) {
	store := NewMockKeyStore()
	k, _ := store.Generate("sign", true)
	sign := k.signFn
	var gotReason string
	k.signFn = func(label string, d []byte, reason string) ([]byte, error) {
		gotReason = reason
		return sign(label, d, reason)
	}
	want := `sign a git commit or tag with key "sign", for ssh-keygen (Apple)`

	a := testAgent(store)
	path := filepath.Join(t.TempDir(), "audit.log")
	a.audit, _ = NewAuditLogger(path)
	pub, _ := ssh.NewPublicKey(k.publicKey)
	if _, err := a.signFor(pub, sshsigBlob("git"), keygenPeer); err != nil {
		t.Fatal(err)
	}
	a.policy = NewPeerPolicy(false, 1, nil) // one per minute: the next is refused
	a.signFor(pub, sshsigBlob("git"), keygenPeer)
	a.signFor(pub, sshsigBlob("git"), keygenPeer)
	a.audit.Close()

	if gotReason != want {
		t.Errorf("key got reason %q, want %q", gotReason, want)
	}
	lines := readLines(t, path)
	for i, l := range lines {
		var rec map[string]any
		json.Unmarshal([]byte(l), &rec)
		if rec["purpose"] != want {
			t.Errorf("record %d (success=%v): purpose = %v", i, rec["success"], rec["purpose"])
		}
	}
	if r, _ := VerifyAuditChain(path); !r.OK {
		t.Errorf("chain broken: %+v", r)
	}
}

// Parse what Apple's ssh-keygen really sends for git signing, through a
// real socket, so the caller identity is resolved the way it is in use.
func TestPromptReasonFromRealSSHKeygen(t *testing.T) {
	const keygen = "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("no", keygen)
	}
	store := NewMockKeyStore()
	k, _ := store.Generate("sign", true)
	sign := k.signFn
	reasons := make(chan string, 1)
	k.signFn = func(label string, d []byte, reason string) ([]byte, error) {
		reasons <- reason
		return sign(label, d, reason)
	}
	a := testAgent(store)

	dir, err := os.MkdirTemp("", "ta") // short: socket paths max out near 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go a.serveConn(c)
		}
	}()

	pub, _ := ssh.NewPublicKey(k.publicKey)
	pubFile := filepath.Join(dir, "k.pub")
	os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(pub), 0o600)
	msg := filepath.Join(dir, "m")
	os.WriteFile(msg, []byte("tree 0\n"), 0o600)

	cmd := exec.Command(keygen, "-Y", "sign", "-n", "git", "-f", pubFile, msg)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	want := `sign a git commit or tag with key "sign", for ssh-keygen (Apple)`
	if got := <-reasons; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
