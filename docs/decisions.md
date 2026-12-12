# Decisions

One-line architecture and strategy calls, newest first.

- **2026-12-12** — The Touch ID dialog names what is signed, the key and the caller, from facts only: the signed data and the audit-token identity. Process-tree hints (repository, ssh destination, terminal app) stay out, because a same-user process can fake them and the dialog cannot mark them as unverified (PER-64).
- **2026-12-12** — Every refused signature carries a stable `reason` token in the audit record and the agent log, because the SSH agent protocol returns only `agent refused operation`. The locked-screen refusal (`mac_locked`) stays: keys remain accessible-when-unlocked, and the agent adds no approval cache or grace window to work around it (PER-232).

- **2026-10-12** — The audit log stays tamper-*evident* locally; tamper-*resistance* comes from shipping it off-host ([audit-shipping.md](audit-shipping.md)). Forward-secure sealing (#19 Phase 2) is deferred, since shipping gives the same property more simply. The macOS unified log is rejected as an audit store: it is lossy, rate-limited diagnostics.
- **2026-10-02** — macOS runners pinned to `macos-26` (was `macos-14`, retired 2026-11-02 per [actions/runner-images#13518](https://github.com/actions/runner-images/issues/13518)). Skipped `macos-15`: next in line for retirement. Exact pin kept over `macos-latest` so toolchain and signing never change silently.
