# touchid-agent

A seamless SSH agent for the macOS Secure Enclave. Drop-in replacement
for [yubikey-agent](https://github.com/FiloSottile/yubikey-agent) —
same protocol, same key shape (ECDSA P-256), no dongle.

* **No hardware to carry.** Every modern Mac has a Secure Enclave. Touch ID is the PIN.
* **Multiple named keys, per-key policy.** `ssh-prod` (touch-required), `ssh-ci` (no-touch, rate-limited), `git-signing` (touch). Lifts yubikey-agent's one-key limit.
* **Hardware non-exportability.** Keys are generated inside the SEP and cannot be extracted. No file to steal, no memory to dump.
* **Fleet-deployable.** Signed, notarized `.pkg` for MDM (Munki / Jamf / Kandji), with a configuration profile that pins agent flags via Managed Preferences.
* **Auditable by default.** Every signing event emits a JSON record (timestamp, key label, peer PID/UID, binary path) to `~/Library/Logs/touchid-agent-audit.log` out of the box — point it elsewhere with `-audit-log`, or ship it to a SIEM. Locally the log is tamper-evident; shipped, it is tamper-resistant ([docs/audit-shipping.md](docs/audit-shipping.md)).
* **Secure by default.** Peer verification is on by default: callers are identified by **code signature** (resolved race-free from the connection's audit token), and only genuine Apple OS SSH binaries (`anchor apple` + `com.apple.{ssh,scp,sftp,ssh-keygen}`) are allowed — so same-UID malware can't drive the agent. Add trusted clients by Team ID / Signing ID / CDHash (or path) with `-allowed-callers`, or opt out with `-no-peer-check`. Per-key rate limiting bounds blast radius if an allowed caller is compromised.
* **Hookable provisioning.** Post-create hooks register new keys with GitHub, an LDAP keyserver, or any HTTP endpoint — pubkey distribution without paste-and-pray. See [docs/hooks.md](docs/hooks.md).

## Installation

**Individual** — same shape as yubikey-agent, by design:

```bash
brew install ignaciojimenez/tap/touchid-agent
touchid-agent -install-plist
touchid-agent -create ssh
export SSH_AUTH_SOCK="$HOME/Library/Caches/touchid-agent/agent.sock"
```

**Fleet** — download the signed `.pkg` and `.mobileconfig` from the
latest [release](https://github.com/ignaciojimenez/touchid-agent/releases)
and push via your MDM. The bootstrap LaunchAgent activates the agent on
each user's first GUI login.

Both channels ship the same Developer ID-signed, notarized universal
binary. No Xcode or Go toolchain required.

## Usage

```bash
touchid-agent -create ssh                  # touch-required (default)
touchid-agent -create ssh-ci -no-touch     # no-touch, for automation
touchid-agent -list
touchid-agent -delete ssh
```

## When signing is refused

The SSH agent protocol cannot say why a request failed. Every refusal reaches
the client as `agent refused operation`, whether you cancelled the prompt or
no prompt was ever shown. The agent records the reason as a stable token in
the audit log's `reason` field and in its own log (`reason=`):

```bash
tail -n 5 ~/Library/Logs/touchid-agent-audit.log | jq -r 'select(.success == false) | .ts + "  " + .reason'
```

| `reason` | Prompt shown | What happened | What to do |
|----------|--------------|---------------|------------|
| `mac_locked` | no | The screen was locked. Keys work only while the Mac is unlocked, and macOS cannot show Touch ID over the lock screen. | Unlock the Mac, then retry. |
| `caller_denied` | no | The calling binary is not in the caller allowlist. | See [caller verification](docs/caller-verification.md). |
| `key_caller_denied` | no | The key's `-key-callers` binding excludes this caller. | Use an allowed caller. |
| `rate_limited` | no | More signatures than `-rate-limit` allows per minute. | Wait a minute. |
| `system_auth_running` | no | A system prompt (unlock, password) held Touch ID. | Dismiss it, then retry. |
| `biometry_lockout` | no | Touch ID is locked after failed attempts. | Unlock the Mac with your password. |
| `biometry_unavailable` | no | This Mac has no Touch ID. | Use a `-no-touch` key. |
| `biometry_not_enrolled` | no | No fingerprint is enrolled. | Enroll one in System Settings. |
| `passcode_not_set` | no | The account has no login password. | Set one. |
| `user_cancelled` | yes | The prompt was dismissed. macOS reports a prompt cancelled by a stuck biometric subsystem the same way. | Retry and tap. |
| `preempted` | yes | Another Touch ID request took the sensor. | Retry. |
| `system_cancelled` | yes | macOS withdrew the prompt. | Retry. |
| `invalidated` | yes | The prompt was invalidated before it completed. | Retry. |
| `signer_error`, `unknown` | — | Unclassified; the `error` field has the macOS error. | Read `error`. |

`mac_locked` is by design, not a fault. An unattended session (a script, or
a coding agent working while you are away) gets it for every request once the
screen locks, and no retry helps until someone unlocks the Mac. The agent keeps
no cache of approvals: each signature with a touch key asks again. See the
[runbook](docs/runbook.md#signing-refused-with-no-prompt).

## Documentation

Full documentation lives in [`docs/`](docs/). Common entry points:

| Topic | Link |
|-------|------|
| Migrating from yubikey-agent | [docs/migration.md](docs/migration.md) |
| launchd setup & socket activation | [docs/launchd.md](docs/launchd.md) |
| Caller verification (allowlisting clients) | [docs/caller-verification.md](docs/caller-verification.md) |
| Threat model | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Post-create hooks | [docs/hooks.md](docs/hooks.md) |
| Operational runbook | [docs/runbook.md](docs/runbook.md) |
| Fleet deployment (MDM, configuration profile, enrollment) | _planned_ |
| Building from source | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Security

Private keys are generated inside the Secure Enclave and cannot be
exported. The agent process never holds key material — signing is
delegated to CryptoKit, which talks to the SEP directly. Keys persist
as opaque SEP-wrapped blobs at `~/.touchid-agent/keys/<label>.json`
(mode 0600), unusable on any other device or user.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full analysis.

## License

[MIT](https://github.com/ignaciojimenez/touchid-agent/blob/main/LICENSE)
