# Changelog

All notable changes to fabric are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/); fabric is pre-1.0 and
EXPERIMENTAL, so on-disk formats and the CLI may change without notice. The
0.9 releases are previews of 1.0.

From 1.0.0, [docs/stability.md](docs/stability.md) governs what a release may
change. Patch releases only fix bugs. A minor release may add commands, flags,
`--json` fields and error codes, and may change a provisional part. Wire and
grant semantics, and anything else stable, change only in 2.0. Each entry goes
under [Unreleased] in Added, Changed, Deprecated, Removed, Fixed or Security.
An entry that changes a provisional part starts with **Provisional:**. In a
1.x release, a change to something stable appears only under Added,
Deprecated, Fixed or Security.

## [Unreleased]

### Added

- `fabric-test-network`, a test program (not shipped): the loopback iroh
  relay and pkarr discovery relay of `tests/support/mesh.rs` as a separate
  process, so a plugin's own tests can run real daemons hermetically. See
  tests/README.md. docs/plugins.md describes smalltalk as an example plugin
  that lives outside this repository.
- **Provisional:** plugins. A plugin is a separate program, `fabric-<name>`,
  that the daemon hands an authenticated stream and the peer's identity
  (`FABRIC_PEER_ID`, `FABRIC_PEER_NAME`, `FABRIC_SERVICE`, granted parts) or,
  for a long-running server, one JSON peer line on its socket.
  `fabric <name> …` runs `fabric-<name>` git style. `fabric plugin add | rm |
  list | parts`, or `plugin = "<name>"` on an `[[exposes]]` entry in
  config.toml. The `fabric-plugin` crate reads the peer and opens streams.
  See docs/plugins.md.
- Plugins `fabric-exec`, `fabric-shell` and `fabric-send-file` (what
  `fabric exec`, `fabric shell` and `fabric send-file` were), `fabric-git`
  with `git-remote-fabric` (`git clone fabric::<peer>/<repo>`, push, fetch),
  and `fabric-mcp` (`fabric mcp expose | connect`), which serves a stdio MCP
  server with per-tool grants over stdio and over Streamable HTTP through
  `fabric edge`.
- The release archive holds fabric and every plugin (`fabric-exec`,
  `fabric-shell`, `fabric-send-file`, `fabric-git`, `git-remote-fabric`,
  `fabric-mcp`). `install.sh` installs them all beside `fabric`, and
  `fabric update` replaces them all, one atomic rename per binary with a
  rollback copy each; `fabric update --rollback` puts the plugins back too.
- `[network] discovery`: publish and resolve addresses through a pkarr relay
  you run instead of n0's DNS (`fabric up --discovery URL`).
- `fabric edge reload`. `fabric edge add | rm | listen` and the reload apply to
  the running daemon at once: new routes work, removed ones answer 404, a new
  listen address is bound.
- A multi-node test harness of real daemon processes on one machine, with a
  loopback relay and discovery (tests/support/mesh.rs, tests/README.md).

### Changed

- **Grants name their kind.** `allow` and `deny` hold `echo` (the one core
  capability), `dial:NAME` (a plain exposure), `plugin:NAME` or
  `plugin:NAME/PART`. A bare service name is an error that says which form to
  use. A reload that changes a peer's parts for a plugin ends its sessions.
- `fabric connect` says why it could not connect (not permitted, not
  trusted, no such service, unreachable after `--wait`), with the error's
  code on stderr, and exits 77 for a refusal and 69 for a fault, instead of
  exiting 0.
- An admission key's join loop joins the members a handshake reports in the
  same round, instead of half an hour later.
- An exposed exec session is ended with SIGTERM, then SIGKILL two seconds
  later, so a plugin can clean up what it started.

- `fabric add` and `fabric remove` write and delete the same `[[trust]]`
  node rule as `fabric trust add/rm node:<id>`. `fabric trust add` on an
  existing node rule keeps its address hint and direction.
- A peers.toml that cannot be read, parsed or validated never closes the
  book in force: the reload reports the error and nothing changes.

### Removed

- The in-process services and their dispatch: exec, shell and send-file run as
  plugins, and `ControlRequest::Shell | Exec | SendFile`, the one-shot
  rendezvous sockets and the service-specific reconnect notices are gone. A
  shell that resumes after a transport loss now does so silently.
- The audit log's `shell_start` / `shell_end` events and pre-auth refusal
  records: a plugin session is recorded as the exposed command that served
  it, and a node that is not trusted is refused at the handshake unrecorded.
- `fabric-service-api`, replaced by `fabric-plugin`.

- Every legacy and compatibility path. All machines run one format:
  - `peers.toml` holds only `[[trust]]` rules. `[[peers]]` is gone: a node
    rule carries `name`, `addr`, `roaming`, `dial_only` and `inbound_only`.
    The `format` field, the format-less migration, the generated
    `allow_shell`/`allow_exec` rollback mirrors and the old
    `~/.local/share/fabric/peers.toml` location are gone, and unknown fields
    in `peers.toml` or `config.toml` are errors.
  - `config.toml` no longer accepts `allow_shell`, `allow_exec` or `peers`.
  - The machine-wide `--allow-shell`/`--allow-exec` flags on `up`, `restart`,
    `service install` and the hidden daemon commands, and the matching
    fields in status and restart replies.
  - The direct-ALPN fallback for peers that refuse `fabric/mux/2`, the
    one-shot `fabric/shell/0` protocol (shell is `fabric/shell/1` only), the
    24-byte tunnel Hello, telemetry snapshots without a window, and reading
    error codes from the refusal texts sent before codes existed.
- File sync: `fabric sync`, `syncs.toml`, the `fabric-sync` companion
  binary and crate, its services, the `fabric/sync/1` ALPN and the
  daemon-to-companion bridge, and the `sync_runtime` field of
  `fabric status --json`. Releases ship `fabric` alone, and the updater and
  installer accept only that one-member archive. Nothing cleans up an
  installed companion binary or service: remove them by hand.
- Git over fabric: `fabric git` (`share`, `unshare`, `grant`, `revoke`,
  `install-helper`, `ls`, `status`), `fabric://` URLs and the
  `git-remote-fabric` helper, the Git service and its ALPN, and
  `[[git_remotes]]` in `peers.toml` (an existing table is ignored).
- The local certificate authority: `fabric ca` and `fabric cert`.
- The old ways of joining: `fabric join` over ssh, `--runtime-peers` mode
  with its control-socket API and expiring runtime grants, and daemon pairing
  (the `fabric/pair/1` ALPN). Admission keys (`fabric up --key`,
  `fabric trust`) replace them; `[[peers]]`, `fabric add` and `fabric remove`
  stay. The runtime-peer and pairing error codes are gone from
  docs/errors.md.

## [0.9.4] - 2026-11-03

### Fixed

- Foreground daemons hold the lifetime lease, preventing identity activation
  from bypassing daemon teardown; stale control sockets are recovered.
- Identity activation recovery waits for an already-stopping daemon's lifetime
  lease even after its control socket closes. Interrupt, terminate, and hangup
  signals cannot interrupt the stop/swap/restart recovery window.
- Identity preparation removes failed scratch-key writes and sweeps abandoned
  scratch keys under its lock. Only malformed pending keys are replaced;
  pending-key I/O failures are reported without replacing the key.

## [0.9.3] - 2026-10-28

### Added

- `fabric identity prepare|activate|status [--json]` supports in-place consumer
  re-keying without dual-identity serving. Preparation durably stores one private
  pending key; guarded activation uses a single rename and waits for the
  service-aware restart to report the new NodeID. Lost-reply retries return
  `already_active`; `identity_busy`, `identity_mismatch`, and `restart_failed`
  distinguish contention, stale guards, and retry-only-restart recovery.
  Peer policy, exposures, receipts/revocation history and audit remain local;
  old transport sessions, connections and dial declarations are retired.
  Sync keeps its history but changes its NodeID-derived author. Retired secret
  keys are deleted after the conservative ten-minute overlap upper bound.
  Foreground daemons participate in the bounded stop/restart handshake; failed
  pre-rename swaps best-effort restore the current daemon and discard stale
  handoffs. Live runtime-policy mode overrides stale markers. Cleanup failures
  do not block inspection, and preparation replaces corrupt pending keys.
- **Provisional:** runtime peer records support immutable `expires_at` deadlines
  within the next 600 seconds. Existing atomic batches can install a prepared
  next NodeID's exact grants and schedule the old owner record's retirement.
  Timed policy generations close expired access independently of blocked disk
  writers, preserving static/other-owner grants; automatic removal reuses
  admission/session cancellation, connection retirement and durable completion
  receipts. Expiry reserves conflict-checked receipt IDs and capacity, fences
  stale sweep generations, survives restart, and uses a re-anchored progressing
  monotonic floor across forward wall steps and rollback. Runtime state that
  has used expiry cannot be
  downgraded to strict readers lacking these fields.
- **Provisional:** opt-in pairing permit issue/query/cancel control requests,
  with private durable state, immutable exact policy with a versioned digest,
  bounded lifetime and reserved terminal receipt capacity (1,024 globally,
  128 retained attempts per owner). Read-only polls never fsync or take the
  admission barrier; outstanding permits expire conservatively on restart.
  Runtime state that has never used pairing remains readable by 0.9.2;
  state that has used pairing is not downgrade-compatible. Permits grant no
  service access.
- **Provisional:** runtime mode accepts the restricted `fabric/pair/1` protocol
  for authenticated one-time permit presentation and bound-node attempt status.
  Pending identities receive no ordinary service access. Connection and rate
  limits bound untrusted work; restart rejects unfinished attempts durably.
- **Provisional:** pending nodes and permit owners can exchange opaque bounded
  admission messages through `send`/`receive` and `pair_send`/`pair_receive`.
  Sequence/digest replay, acknowledgments, shared byte/message budgets, and
  memory-only queues preserve limits across reconnect without granting access.
  Exchange polling is nonblocking and memory-only; idle expiry ticks never fsync.
  Authenticated exchange traffic has an independent rate bucket. Pre-auth frames
  retain a 4 KiB cap; authenticated over-cap frames reject the associated attempt.
  Sending to an attempt that cannot exchange returns a coded refusal.
- **Provisional:** permit owners can atomically confirm a verified pending
  identity, installing exact peer/grants and a durable completion receipt in
  one transaction with a final commit-time deadline check. Explicit rejection
  records a receipt without access. Historical retries report current access
  and never reinstall grants withdrawn after confirmation.
  Completion IDs are scoped by owner; historical retries never republish policy
  or reopen quarantine. Confirmation refuses every already-trusted NodeID.
  Restricted network replies omit owner creation IDs, effective-access provenance
  and private completion metadata; owner control retains the full report.
  Every runtime-state writer refuses quarantine until explicit reload, even
  when both the commit worker and fault-record worker fail. Lost-reply confirm
  retries must resend the identical body, including the original policy revision.
- **Provisional:** joining consumers can perform pinned-gateway restricted pairing
  operations through `pairing_remote` on their existing daemon control socket.
  The bridge uses that daemon's identity, bounded frames/concurrency/deadlines,
  and no temporary ordinary peer trust or implicit retries.
  Remote error-bearing replies are rejected without reflecting gateway error text.
  Each exchange reconnect authenticates a small status frame before larger payloads;
  bridge replies omit provenance and private completion metadata.

### Security

- Restricted pairing uses a separate 32-handler pool, with at most two active
  connections per authenticated NodeID, one bidirectional stream, no unidirectional
  streams and small receive windows. An extra bidi or any uni stream closes the
  connection immediately, including streams opened with initial transport credit.
  Capacity exhaustion sends an explicit application close (503) after
  authentication, not a handshake abort. Pairing framing and runtime validation
  reads have deadlines. At most 32 network read workers may wait for the runtime
  mutex, retaining worker capacity even after socket timeouts. With runtime mode disabled,
  ordinary handlers still reserve capacity before accept for their entire life;
  with it enabled, saturated ordinary work is refused rather than queued, so
  pairing never waits behind ordinary handlers.
- `fabric/pair/1` is reserved and cannot be registered as a direct exposure even
  when runtime mode is disabled.

## [0.9.2] - 2026-10-16

### Fixed

- A preferred duplicate connection arriving after mux admission no longer
  closes a fresh tunnel request whose Hello was never sent. The daemon reopens
  that unserved stream once on the canonical connection, preserving its local
  socket, buffered input and admission deadline (#321).
- Owned exec and shell children terminate when their Linux daemon dies.
  Synced child identity records let startup clean up a crashed daemon's
  matching children on macOS; orderly cleanup ends the process group. Storage
  errors warn and keep exec/shell available, with bounded record waits (#325).

## [0.9.1] - 2026-10-16

### Added

- Exec and shell audit JSONL records identify the authenticated caller, local
  label, exec argv, session, outcome, exit status, duration and payload counts.
  Shell events retain no keystrokes. A dedicated bounded writer fails open,
  reports loss summaries, rotates private files, and exposes its running loss
  counter in `status --json` and `fabric audit`; the reader supports time and
  peer filters and a documented JSON shape. Encoded argv snapshots, retained
  reader results and pre-auth refusal traffic are bounded; truncation and
  refusal coalescing have explicit metadata (#315).

- **Provisional:** opt-in `--runtime-peers` control API persists owner-scoped exact grants, atomic replacement batches, policy revisions and durable request/cancellation receipts without editing static peer input (#312).

### Fixed

- Daemon validation logs and stderr write through bounded background queues,
  counting dropped records when the sink stalls. Telemetry coalesces pending
  snapshots and performs serialization and file writes outside the counters
  mutex, so a stalled diagnostic disk does not block runtime workers (#314).

## [0.9.0] - 2026-10-16

A preview of 1.0. The code is 0.2.41 plus the fixes below. 1.0 comes from this
line; the contract it will hold is drafted in [docs/stability.md](docs/stability.md).

### Changed

- Built-in exec and shell one-shot calls now wait up to 10 seconds for the
  shared local peer and daemon dial capacity, preserving independent sockets
  and one-accept cleanup. A full or expired queue logs
  `fabric:session_limit_reached`; exec also receives a framed error.

- Through a generic dial listener, an exposure's exec child-limit refusal now
  waits for capacity up to the queue timeout (default 10 seconds) before the
  local client sees EOF. `--queue-timeout 0` restores immediate refusal and
  disables local capacity waiting and remote capacity retries. Existing
  admitted requests are not replayed and no child starts above the limit.
- README documents the existing server session limits and the current EOF behavior of refused dial sessions (#306).
- README and the JSON contract distinguish echo status samples from exact-service probes without requiring broader grants (#311).

### Fixed


- Concurrent exec and shell commands use independent one-shot local sockets, preventing one command from unlinking another command's socket. Unused sockets expire after 30 seconds and stale one-shot sockets are removed at startup (#316).
- A failed Unix dial is never persisted, overlong socket paths report `fabric:invalid_argument` and the maximum home length, and failed saved Unix or TCP listeners are skipped at startup and reported by status in `dial_restore_failures` (#297).
- `fabric down` waits up to 15 seconds for lease release through endpoint and child cleanup, so immediate `down && up` succeeds or reports `fabric:daemon_stop_timeout` (fault, exit 69) while still stopping (#298).

- Generic Unix and TCP dial listeners queue new connections at shared per-peer
  and daemon-wide session limits. A bounded queue waits up to 10 seconds by
  default (`--queue-timeout`, persisted with the listener) and
  retries only a remote session-cap refusal before admission, preserving the
  request's bytes and session identity. Queue overflow or timeout logs the
  existing `fabric:session_limit_reached` code; local refusal reporting remains
  unchanged. No wire format or server cap changes.

## [0.2.41] - 2026-10-13

### Added
- `fabric-stdio`, a small crate for writing an exec service: `bridge` and
  `serve_stdio` move bytes between a process's stdin/stdout and a socket with
  explicit read, write and flush loops, carry end-of-file both ways (the socket's
  write side is shut down when input ends, output is closed when the socket
  ends) and never call `std::io::copy`, which on Linux becomes a `splice(2)`
  that holds a pipe's lock while it waits. Provisional: its API may change in a
  minor release. A test fails if the crate ever calls `io::copy`.
- `fabric expose NAME --socket PATH --peer-header` writes one line,
  `{"peer":"<NodeID>","name":"<local name>"}`, to the service's socket before
  any byte the peer sends, so a service can attribute a stream. The name is the
  one in this machine's peers.toml, never anything the peer says; authorization
  stays with the peer's grant; the option is persisted in config.toml
  (`peer_header = true`) and off by default, so existing socket exposures do not
  change. Provisional: the line's format may change in a minor release.
- Stable error codes, specified in `docs/errors.md`: a snake_case code for
  each failure, a class that says what to do about it (`refusal`, `fault` or
  `usage`), the exit status for each class, the `--json` error object and the
  `fabric:<code> ` token that close reasons and wire errors will carry ahead of
  today's text. This adds the `fabric::error` type (in `fabric-config`, so the
  sync companion shares it) and the specification; commands, close reasons and
  `--json` adopt it in the next changes.
- `--json` is accepted by every command, before or after it. A failing
  command now ends with `Error: fabric:<code> <text>` on stderr (the text is
  unchanged) and exits 77 for a refusal, 69 for a fault, 2 for an argument
  fabric rejects and 1 for anything without a code yet; with `--json` it also
  prints the error object on stdout. The daemon's control replies carry the
  code, so a command reports the code the daemon chose. Codes so far:
  `daemon_not_running`, `unknown_peer`, and `invalid_argument` for a bad node
  id, an ambiguous peer name and `expose` arguments. `probe` keeps its exit
  statuses; its `--json` answer gains `code` and `class` fields.
- Close reasons, stream denials and direct-wire Error frames carry the
  `fabric:<code> ` token ahead of the text they always had, so a client can
  tell a refusal from a fault without matching words: both 403 refusals
  (`peer_not_in_allow_list`, `peer_not_permitted_for_service`, revocations
  included), `service_not_exposed`, `session_limit_reached`,
  `session_expired`, `service_unavailable` and `spawn_failed`. A command
  reports the code the other machine sent, `fabric exec` included, and reads
  the refusal texts of daemons older than codes as the matching refusal. A
  failed or skipped connection to a peer is `unreachable` or `peer_offline`,
  and a protocol, TCP address or address hint fabric rejects is
  `invalid_argument`.
- `docs/stability.md`: what is stable, provisional and internal from 1.0.0 on,
  the rules for patch, minor and major releases, deprecation, and how the
  CHANGELOG records each kind of change. The README summarizes it.
  `inbound_only` is part of the stable trust model and `--peer-header` is
  provisional.

- `--json` success output for the commands other programs parse: `id`,
  `peers`, `status`, `dial` (`{"socket"}`, or `{"address"}` with `--tcp`),
  `expose`, `unexpose`, `send-file` and `reload-peers`, each one object on
  stdout and nothing else; `addr` was JSON already and is unchanged. The shapes
  are in `docs/json-output.md` and pinned by golden files in
  `tests/golden/json/`, so changing one fails a test.

### Changed
- README: the sentences that said a peer without an `echo` grant shows as offline
  now describe the `echo not granted` state, and the `peers.toml` field list gains
  `inbound_only`.
- README, sync and architecture: the workspace is five crates, not two; the sync
  bridge is how the companion runs in production, not a bridge "no production
  request selects"; the exec and shell sections no longer carry before-and-after
  measurements and notes about what an earlier README claimed, which belong in
  this file. The behaviour they described is unchanged.
- README, peer config: the declarative section said that reloading does not close
  active tunnels or shells, which contradicts the Commands section and the code
  (a reload ends the sessions the new file no longer allows); it now says what
  happens. The `peers.toml` field list gains `dial_only`, and its introduction is
  no longer split from the list. The provisioning example grants `echo`, which
  `fabric ping` needs. The troubleshooting entry for a daemon and CLI that
  disagree about the home drops its consumer-specific asides.
- README, Commands: `probe`, `send-file`, `doctor`, `update`, `exec`, `ca` and
  `cert` were not documented; they are now, with the exit statuses and the inbox
  path checked against the binary. `fabric ping` and `fabric status` say they need
  an `echo` grant, `--json` is described once for every command, and the claim
  that `config.toml` stores shell policy (false since format 2, where each
  peer's `allow` list holds it) is gone.
- README, install and join steps: the quick start now grants `echo` on both
  sides, because `fabric ping` and the reachability check in `fabric status` use
  it and a peer without that grant is refused and listed as offline; the join
  steps say the same about `--allow shell,exec` (which omits `echo`). The manual
  upgrade script compared `fabric --version` with the bare tag, which aborts for
  every release since tags dropped the commit suffix (`0.2.40+a2ca935` is not
  `0.2.40`); it now accepts the version with its suffix and was run against the
  published 0.2.40 archive. A stale paragraph about a planned transition release
  is replaced by what the updater accepts.
- A failure's stderr line is now one line, `Error: fabric:<code> <text>`,
  where it used to list each cause on its own `Caused by:` line.
- `fabric exec` reports a refusal or a failure to start the remote command as
  `Error: fabric:<code> peer "<name>" <text>` (it printed
  `fabric: peer "<name>" <text>`); its exit statuses are unchanged.

- `fabric add --inbound-only` (`inbound_only = true` in `peers.toml`) for a peer
  that only ever connects here, such as a phone. It is served under its grants
  when it connects. This machine never dials, probes or announces to it: the
  liveness loop, the start-up announcement, the network-change checks and
  `fabric status` leave it alone, so it is never reported offline, and `fabric
  ping`, `exec`, `shell`, `dial` and sync for it are refused with a message that
  says why. `fabric status` and `fabric doctor` show it as `inbound-only`,
  connected or not connected, and doctor does not ask for its build. The flag
  is the opposite direction from `--dial-only` and cannot be combined with it.
### Fixed

- A peer that has not granted this machine `echo` is no longer reported offline.
  `fabric status` and the liveness probe measure a peer with an echo ping, and a
  peer that trusts this machine but grants nothing refuses it; that refusal was
  read as "unreachable", so `status` listed a live peer as `offline` with
  "not permitted for service echo" as the reason, and the health loop counted
  failed probes against it. It is now `reachable` with `echo not granted`
  (`fabric status`), `reachable: true` plus `echo_denied: true` and `error: null`
  (`status --json`, and the daemon's `ReachabilityStatus` reply, an additive
  field), an `info` line in `fabric doctor`, and `fabric ping` says the peer is
  up but has not granted `echo` (same exit status 77 and code as before). A peer
  with no echo grant has no round trip to report, so it adds nothing to the path
  telemetry. `fabric join` still grants `shell,exec` by default; add `echo` for
  `fabric ping` to work.

- `fabric exec` no longer loses a refusal to a broken pipe. A peer that refuses
  exec answers and closes the stream without reading the command, so the
  client's write of the command could fail with `Broken pipe` while the refusal
  was already waiting to be read. The client reported that write error, exited 1
  and, under `fabric doctor`, turned a peer that refuses exec by design into an
  `unknown` build finding that fails the run. The client now reads the answer
  first and keeps the write error only when nothing answers. An end-to-end test
  runs `fabric doctor` against a peer that does not grant exec and requires an
  informational `versions` line; it failed about one run in twenty-five before.

### Changed

- `fabric update --url` no longer installs whatever matches the hash. The
  updater runs the staged binary and compares its version with the installed
  one before anything installed changes, as the release-tag path already did:
  an older build, a build with the same version number but a different commit,
  the same build again, or a version it cannot compare is refused with
  `nothing was installed` unless `--allow-downgrade` is given. A new optional
  `--expect-version VERSION` requires the staged binary to report exactly that
  version, and `--allow-downgrade` does not waive it. Scripts that update to a
  newer build keep working unchanged; one that reinstalls the same build or
  installs an older one now needs `--allow-downgrade`.

### Fixed
- A network change can no longer stall the recovery that follows it. The rehome
  loop awaited iroh's network-change notice with no deadline, so a notice that
  never returned (a wake from sleep is the likely moment) left that loop, and
  with it the held-connection check and the announcement to peers, stuck for
  good. The notice now has a ten-second deadline, logs
  `network_change_notify_timeout` when it is missed, and the loop carries on.
  (Issue 21.)
- `fabric exec` no longer loses a refusal to a broken pipe. A peer that refuses
  exec answers and closes the stream without reading the command, so the
  client's write of the command could fail with `Broken pipe` while the refusal
  was already waiting to be read. The client reported that write error, exited 1
  and, under `fabric doctor`, turned a peer that refuses exec by design into an
  `unknown` build finding that fails the run. The client now reads the answer
  first and keeps the write error only when nothing answers. An end-to-end test
  runs `fabric doctor` against a peer that does not grant exec and requires an
  informational `versions` line; it failed about one run in twenty-five before.

- A tunnel session that finished on both sides no longer logs a reconnect or
  rewrites telemetry. A short session (one request per connection through a
  dial listener) often loses a race: the far side finishes its stream, and the
  client's attach reads the end of it before its own writer has noticed the
  session is complete. The retry loop took that for a lost transport, recorded
  a reconnect attempt, logged `generic dial lost its transport; reconnecting`
  and rewrote `telemetry.json`, for a session with nothing left to resume. On a
  live pair that was about thirty warnings a minute and roughly doubled the
  validation log. A session with both sides finished and everything
  acknowledged is now over however its last attach ended. A transport that ends
  under a live session retries as before. A two-process test carries 2,400
  short sessions and requires zero reconnect attempts; it failed on every run
  before (13, 35 and 31 attempts in three).
- `fabric exec` no longer loses a refusal to a broken pipe. A peer that refuses
  exec answers and closes the stream without reading the command, so the
  client's write of the command could fail with `Broken pipe` while the refusal
  was already waiting to be read. The client reported that write error, exited 1
  and, under `fabric doctor`, turned a peer that refuses exec by design into an
  `unknown` build finding that fails the run. The client now reads the answer
  first and keeps the write error only when nothing answers. An end-to-end test
  runs `fabric doctor` against a peer that does not grant exec and requires an
  informational `versions` line; it failed about one run in twenty-five before.
- `fabric exec` no longer loses a refusal to a broken pipe. A peer that refuses
  exec answers and closes the stream without reading the command, so the
  client's write of the command could fail with `Broken pipe` while the refusal
  was already waiting to be read. The client reported that write error, exited 1
  and, under `fabric doctor`, turned a peer that refuses exec by design into an
  `unknown` build finding that fails the run. The client now reads the answer
  first and keeps the write error only when nothing answers. An end-to-end test
  runs `fabric doctor` against a peer that does not grant exec and requires an
  informational `versions` line; it failed about one run in twenty-five before.
- A stopping daemon ends every session and waits (up to two seconds) for the
  exec children bound to them. A child left running holds the pipes its daemon
  read; a daemon thread parked reading a pipe that a sleeping child holds locked
  cannot be killed until the child lets go, so the process could not exit. The
  watchdog already killed children before leaving; an ordinary stop did not.

### Tests
- A daemon-level regression test for the 0.2.40 freeze: a real exposure whose
  command answers with one line and then copies an idle socket into a dup of its
  stdout (a `splice(2)` on Linux), twelve idle sessions held open on a
  two-worker runtime. The runtime must keep ticking, the daemon must answer
  `status`, and a new session must still be served. It hangs against the code
  before 0.2.40.

## [0.2.40] - 2026-10-13

### Fixed

- An idle terminal attach no longer stops the daemon. A pipe read or write
  takes the pipe's lock first, even on a non-blocking descriptor, and a child
  that sleeps holding that lock parks whoever touches the other end. A terminal
  service that copies its session socket into its stdout with `std::io::copy`
  does exactly that on Linux (std turns the copy into `splice(2)`, which sleeps
  with the output pipe locked until the socket has data), so the daemon's next
  read of the child's stdout, made from inside a task, parked a runtime worker
  for as long as the terminal was quiet. Attaches to a quiet terminal froze a
  Linux daemon for about three minutes at a time until the stall watchdog ended
  it (five times in four days). The exposed-exec and exec services now read and
  write a child's stdin, stdout and stderr on threads of their own, through
  bounded channels, so a locked pipe costs one parked thread. A regression test
  reproduces it with children that copy an idle socket into their stdout and
  fails (the runtime stops) if the pipes go back on a runtime worker.

### Added

- Info-level validation-log events for the lifecycle of exec children:
  `exposed_exec_started` and `exposed_exec_exited` (session, peer, command,
  pid, exit status) and `child_pipe_closed` for every pipe (which pipe, how it
  ended, bytes moved, how long it was open, its longest silence), plus
  `child_pipe_long_wait` for a read that waited more than 30 s.

- The stall report describes each child the daemon has: the command line it
  carries, the wait channel and system call it is in (`child-details=[PID:S
  cmdline="..." wchan=... syscall=...]`), and the wait channel of every process
  that holds an end of the pipe a stuck thread is reading. A forked child that
  has not yet executed still carries the daemon's own command line, one that has
  executed carries the command it was started for, so the next stall says
  whether a spawn was waiting on a slow exec or something else was reading that
  pipe.

### Tests

- A regression test starts six children that write nothing and never exit,
  reads their stdout and stderr, and requires the runtime to keep running.

## [0.2.39] - 2026-10-12

### Added

- A stall report names the request behind a stuck spawn. Every child the daemon
  starts is labelled with its service, program and the requesting peer; the
  report lists the spawns still in progress with their age (`spawns-in-flight=N
  [label Ns; ...]`), and a spawn that takes a second or more is logged as
  `slow_child_spawn` even when it succeeds. The previous report showed a thread
  waiting on the pipe a spawn uses to learn whether the new program ran, held by
  a child named like the program, but not which request that was.

## [0.2.38] - 2026-10-10

### Fixed

- Starting a command no longer takes one of the daemon's runtime workers for as
  long as the operating system takes to start it. `Command::spawn` waits on a
  pipe until the child has executed; called inline in the exec, Git and
  exposed-exec services it parked a worker in that wait. Two stalls in a day
  had one worker in an uninterruptible pipe read and the daemon's only child
  a command it had just started, which stopped the whole runtime until the
  stall watchdog ended the process. The spawn now runs on the blocking pool with
  a 20 s limit: a spawn that does not finish fails that one request, and a child
  that appears after the limit is killed.

### Added

- The stall report names what each stuck thread is waiting for: the system call,
  the descriptor it was given, what that descriptor is, and for a pipe or socket
  every process that holds an end (`stuck-threads=[... fd=23 pipe:[N]
  held-by=[PID:S/name ...]]`), so the next freeze shows whose write it was
  waiting for.

## [0.2.37] - 2026-10-09

### Fixed

- A closed tunnel session now closes its socket to the target. Closing shut down
  only the half the session writes; the task that reads the target kept the
  other half, so the fd stayed open for ever with the FIN already sent: a
  socket in FIN_WAIT_2 whose peer kept talking into a buffer nobody would read.
  A daemon gained hundreds of them (555 holding 202 MiB after a day and a half
  on one host, about 320 on each of two Macs), and on a Mac they drain the
  machine's shared network buffers until every socket on it, including other
  programs' replication, fails with "No buffer space available". The count
  grew with uptime, every time a session ended without its target closing first
  (eviction, expiry of a detached session, a revoking reload). The reader now
  stops when its session closes.

### Added

- A frozen daemon ends itself instead of staying frozen. If the async runtime
  stops running, a watcher thread that no runtime stall can stop logs
  `runtime_stalled` after 60 s, with where each thread waits, the kernel's CPU,
  I/O and memory pressure, whether the daemon's cgroup is throttled, the
  processes on the machine stuck in uninterruptible waits, and the daemon's own
  children. After 180 s it kills those children and ends the process with
  status 70, so the service manager starts a fresh daemon that dials its peers.
  Two hosts' daemons stopped in one morning: one for 226 s and then recovered,
  one for good, and a daemon that is alive and serves nothing used to stay that
  way until someone logged in. The children are killed first because a thread
  blocked on a pipe a child holds open keeps the process from ending, so
  systemd never sees it exit and never restarts it (a unit with
  `KillMode=process` leaves children alive on purpose); that is how the second
  one stayed down. A gap in which the watcher was paused too (a laptop asleep, a
  stopped process) is not counted. `FABRIC_STALL_REPORT_SECS` and
  `FABRIC_STALL_ABORT_SECS` change the limits, and `0` disables the abort. The
  cost is two wakeups every 10 s.

## [0.2.36] - 2026-10-09

### Added

- The validation log records every closed peer connection: `peer_connection_closed`
  with the peer, whether this side dialled, how long the connection lived and
  the reason (`closed by peer: <code>` with any text the peer sent, a timeout, a
  reset, or this side closing it). Every "peer is offline" that follows a lost
  connection starts with one, and until now nothing recorded it, so a run of
  them could not be told apart: a peer that went away, a transport that timed
  out, or a connection fabric replaced on purpose. Closures are rare, so it
  costs nothing while idle.

## [0.2.35] - 2026-10-07

### Fixed

- A dial-only peer no longer makes its own connection to this machine churn.
  0.2.33 stopped reading the streams a dial-only peer opens on the connection
  this machine dialled to it, so that it could not hold the daemon's stream
  slots. The peer's health probe then went unanswered, and a peer that gets no
  answer decides the connection is dead, closes it and dials again every 40
  seconds or so, each time leaving a window in which this machine refused its
  own requests to that peer as offline. Such a stream is now read and refused
  at once with the usual "not permitted" answer, from that connection's own
  loop and holding none of the shared slots, so the peer keeps its connection
  and still cannot use anything. In a two-node test the peer saw 9 different
  connections in a minute before and 1 after.

## [0.2.34] - 2026-10-07

### Fixed

- The Nix package reports its own version and commit. `flake.nix` named the
  package `0.2.1` whatever the crate said, and the sandbox has no git, so a
  daemon built from Nix read `0.2.33+unknown` and could not be told from any
  other build of that release. The flake now takes the version from
  `Cargo.toml` and hands its own revision to the build, the way CI hands over
  `GITHUB_SHA`, so a pinned build reads the same `0.2.N+<commit>` as the
  release binaries and the store path is `fabric-0.2.N`. A build from a dirty
  tree still reads `unknown`.

## [0.2.33] - 2026-10-07

### Security

- A peer can be marked **dial-only**: this machine may dial it, and it may
  never use anything here. For a host that runs code you do not trust, such as
  a CI runner. Set it with `fabric add <nodeid> <name> --dial-only`, or
  `dial_only = true` in `peers.toml`. Until now the only thing keeping such a
  host out was an empty `allow` list on each machine, which one `fabric add
  --allow`, a `fabric join` or a hand edit could undo without anything saying
  so. The flag is enforced where grants are decided, so it wins over whatever
  `allow` says; a re-add, a join or `fabric git grant` cannot lift it and is
  refused with a sentence that says why; undoing it means `fabric remove`. A
  dial-only peer is also not let in as an inbound connection, and a connection
  this machine dialled to it is not read for streams it opens back. That closes
  a second path the grants never covered: any peer let in at the transport can
  open mux streams that never send a header, and 32 of them held every stream
  slot on the daemon for ten seconds at a time, whatever the peer was granted.
  `fabric peers` prints `dial-only`; `fabric doctor` reports a dial-only peer as
  information and a dial-only peer whose file still lists grants as a problem.
  A saved file always carries `allow = []` beside the flag, so a rolled-back
  build that has never heard of it grants the peer nothing either.

### Added

- `bin/fabric-sweep-target` removes the build output in a cargo target
  directory that no recent build used and keeps the rest, so a cache stays
  small without a rebuild from scratch. Cargo reads every unit's fingerprint
  on every build, fresh or not, but APFS (and Linux relatime within a day)
  moves a file's access time only while it is older than its modification
  time, so each sweep re-arms the fingerprints and keeps each unit's last use
  in `.fabric-sweep.json`. A unit unused for `--days` before the newest use in
  its directory goes, so an idle cache keeps what its last builds used.
  `--arm` then `--since-arm` around a set of builds shrinks a cache to exactly
  what they read. A profile a running build holds locked is skipped.
  `--dry-run` and `--self-test` are built in.

## [0.2.32] - 2026-10-04

### Fixed

- `fabric status` no longer marks a trusted peer `[not in peers.toml]` in its
  session history and path latency blocks. Those totals are filed under
  whatever named the peer when they were recorded, which is its NodeID when a
  caller dialled it by id, and status matched them against peer names only.
- `fabric doctor` no longer reports a peer with an empty allow list as a
  problem. Granting a known peer nothing is a valid choice, and it is what
  `fabric add` without `--allow` and the default side of `fabric join` write,
  so doctor exited 1 on a correct configuration. It now says so as
  information, and also reports that peer's reachability, which the old
  finding hid.

## [0.2.31] - 2026-10-04

### Fixed

- A peer whose access is removed now loses what it already had open. Before
  this, `fabric reload-peers` (and `fabric remove`, which reloads) checked the
  new grants only for new connections, so a session admitted earlier outlived
  the grant that let it in. A reload that succeeds now ends every session,
  stream and direct connection the new peer book no longer allows, attached or
  detached. The peer's other services carry on, and so do this machine's own
  sessions to other peers. A reload that fails ends nothing: a file that does
  not parse still closes the daemon to new connections, but one bad edit can
  no longer cut a live session. A Git request already running finishes; the
  next is checked against the new grants.

### Compatibility

- The bytes a client outside fabric uses to reach a service exposed with
  `fabric expose` are now a compatibility surface: the exposure's name as the
  ALPN, one stream per connection, and the tunnel's Hello, Data, Ack, Close and
  Error frames. They are described in `docs/tunnel-wire.md`, and a test that
  speaks them from hand-written bytes fails if they change. The wire itself is
  unchanged from 0.2.30.

## [0.2.30] - 2026-10-01

### Fixed

- Ctrl-C ends `fabric shell` while it waits: for a connection, a protocol
  probe, or a reconnect. The terminal is raw, so the key reached a daemon that
  was not reading, and a person waiting on an away peer could not get out. The
  terminal is put back on the way out, and the exit status is 130.
- A peer that is away is waited for, not reported as offline. The shell says
  `waiting for a connection to the peer (Ns so far); trying again in Xs;
  Ctrl-C stops`, and a first session gives up after two minutes with a
  sentence instead of holding the terminal (`FABRIC_SHELL_CONNECT_DEADLINE_SECS`
  overrides the bound). Each attempt to open the session is bounded at 10 s.

## [0.2.29] - 2026-10-01

### Fixed

- An update run through `fabric exec` on a Mac returns its exit status. The
  restart it hands to a detached process now waits for the updater to exit (at
  most 30 seconds) before it stops the daemon, so the caller no longer sees the
  exec stream close without a status after an update that worked.

## [0.2.28] - 2026-10-01

### Changed

- No functional change. Released to check that an update run through
  `fabric exec` on a Mac now completes.

## [0.2.27] - 2026-10-01

### Fixed

- An update that `fabric exec` or `fabric shell` started on a Mac now
  completes. The restart stopped the daemon that the updater ran under, which
  killed the updater before it started the new daemon, and the verifier then
  rolled the update back. The restart now runs as the managed binary's own
  `service install` in a session of its own, with its output in
  `logs/update-restart.log`, and the verifier confirms the new version or rolls
  back as before.
- A release whose bytes equal the installed pair installs and restarts nothing.
  Run through `fabric exec` on a Mac, such an update used to leave the daemon
  stopped, because the verifier could not tell it from an update that never
  began.

## [0.2.26] - 2026-10-01

### Changed

- No functional change. The second of two updates that check, on a Mac
  running the signed app, that an update keeps the privacy permissions macOS
  granted before it.

## [0.2.25] - 2026-10-01

### Changed

- No functional change. Released to check, on a Mac running the signed app,
  that an update keeps the privacy permissions macOS granted before it.

## [0.2.24] - 2026-10-01

### Added

- `fabric service install --macos-signing-identity <SHA1>` runs the macOS
  service from `~/Applications/Fabric.app`, a copy of the installed pair signed
  with that certificate under fixed identifiers. macOS keeps a privacy
  permission (Desktop, Documents, Downloads, Photos, local network) against the
  code signature of the program responsible for an access, and every command
  `fabric exec` runs counts as the daemon's. An ad hoc signed release binary is
  a new program after every update, so those commands asked again each time.
  The identity is remembered, and every update re-signs the new build the same
  way. An install that changes no bytes leaves the app untouched. If signing
  fails, the service runs the installed binary directly and warns.
  `--no-macos-signing-identity` and `fabric service uninstall` remove the app.
  The launch definitions still name the installed binary as argv[0], so the
  updater and its rollback are unchanged.
- With a signing identity configured, `fabric doctor` reports whether the macOS
  service runs the installed build signed with it, and names
  `fabric service install` as the repair when it does not.

### Fixed

- A remote shell is hung up however its session ends. A daemon that shut down
  with a shell open whose program does not end on end-of-file (an editor, a
  build, a raw-mode program) left that shell running, and the session's blocking
  terminal reader and child wait kept the daemon's process from exiting until
  the service manager killed it. The shell now gets SIGHUP, then SIGKILL two
  seconds later if it is still there. A session that ends on an error or a
  cancellation no longer waits without a bound for a shell that ignores SIGHUP.

## [0.2.23] - 2026-09-30

### Fixed

- A shell whose framing or output stream fails now terminates and reaps its
  PTY child and joins its blocking workers before returning the error. A
  client disappearing during startup can no longer leave an orphaned shell
  that prevents orderly daemon shutdown. Normal shell output and exit status
  continue to drain before the session completes.
- Partial shell frames retain their read progress while output, resize or
  signal handling runs, preventing interleaved traffic from corrupting framing.

## [0.2.22] - 2026-09-30

### Fixed

- An echo probe whose transport closes during simultaneous startup retries
  once on the selected connection. Permission refusals remain immediate and
  repeated closures remain bounded. This avoids a false reachability failure
  when canonical connection selection replaces the first probe's path.

## [0.2.21] - 2026-09-30

### Fixed

- Known-offline peers close new local dial requests immediately. Absence is
  normal for every machine, including in the sync companion; background retries back off with jitter to about an
  hour, without recording each retry as a connection failure.
- Simultaneous connection admission converges on one connection without
  closing an already-admitted connection or losing the generation-preface race.
  A returning peer can replace a silent canonical path before its idle timeout.
- Generic Unix and TCP dials persist by canonical peer ID and restore after a
  daemon restart, including an allocated TCP port. Config writes are atomic and
  daemon read-modify-write operations are serialized. `fabric undial` removes
  the declaration and its listeners.
- Interface, address, wake and relay-return notifications refresh paths and
  announce to trusted peers while preserving usable sessions. An offline
  uplink no longer causes repeated endpoint recycling.
- Finished services drain their buffered final response before their tunnel
  expires, preserving a replacement shell's exit status during restart races.

### Added

- `fabric peer-events --watch` and the local `peer_events` control request:
  cursor-based presence transitions, a daemon instance token and reset
  snapshots. Consumers can wake a peer retry as soon as its connection returns.
- Linux and macOS CI coverage for offline, restart, simultaneous-connect and
  network-change contracts, including virtual five-minute/four-hour outages
  with real endpoints returning at a changed UDP address.

- **CI refuses real machine, person, and agent names.** `bin/check-public-text`
  fails on the names of real machines, home directories under `/home/` or
  `/Users/` that are not an invented example, `person/` IDs that are not an
  invented example, and internal agent and mission IDs. It runs as the
  `public-text` job, after a self test that plants each kind of name and proves
  the scan refuses it. Examples, tests, and docs now use invented names such as
  `laptop`, `vps`, `/home/example`, and `person/alex`.

### Removed

- Dated status and rollout documents: the parked single-server supervisor plan
  and two July 2026 reliability reports. Their lasting design, how a peer probe
  decides a peer is alive and why it stays simple, is now
  `docs/peer-liveness.md`.

## [0.2.2–0.2.20] — Earlier releases

### Removed

- **The sync engine is out of the `fabric` binary.** The repository is a
  workspace: the core `fabric` crate keeps what the daemon needs to authorize
  and forward sync streams and to report status, which is the `syncs.toml`
  config and its validation, the staging commands, the local bridge, the wire
  framing with the unavailable reply, and a few shared definitions (content
  hash, path form, atomic write, peer refs). Everything that decides what to
  sync lives in the new `fabric-sync` crate: the manifest algebra, a node's
  durable state, the wire sessions, the engine, the state lease, the bridge
  transport, and the companion runtime. The embedded engine path, the
  `FABRIC_SYNC_OWNER` knob, and the daemon's in-process sync transport are
  gone; a daemon always delegates. The core went from 53,911 lines of Rust to
  36,334, of which 2,873 are sync; `fabric-sync` is 17,502. Nothing on the wire,
  in `syncs.toml`, in the durable state, or in the service definitions changed;
  the release archive still ships exactly `fabric` and `fabric-sync`.
- The mixed-fleet matrix now runs its old side as a real deployed binary from
  before the process boundary (`FABRIC_OLD_BIN`), which is the build a roaming
  peer still runs; there is no other embedded engine to stand in for it.

### Changed

- **`fabric-sync` no longer depends on the daemon's crate.** What the two
  processes share, the fabric home's layout, `syncs.toml` and its validation,
  the staging commands, the local bridge, the wire framing, the status types
  and the build version, moved from the core into a new `fabric-config` crate
  that both depend on; the core re-exports it, so every `fabric::sync` path
  still resolves. The companion speaks its few control-socket messages from
  that crate, pinned to the daemon's definitions by a test. `fabric sync ls`,
  `stage`, `staged`, `publish` and `discard` now run in `fabric-sync`: `fabric
  sync` parses them exactly as before and hands them to the `fabric-sync`
  installed beside it, so their output and columns are unchanged, and
  `fabric-sync sync <command>` runs them directly. `add`, `rm` and `reload`
  still run in `fabric`, because `add` checks selectors against the daemon's
  peer book. On Linux the companion binary is about 1 MB smaller, because it no
  longer carries the unwinding tables the linker kept for daemon code it never
  ran; on macOS the commands' code moved from one binary to the other.
- **The daemon serves exec, shell, Git and send-file through a registry, on
  a small service interface.** The new `fabric-service-api` crate is what a
  service needs from the base network: an authenticated stream from one peer
  for one service, the word its grant uses, and a way to tell its local
  command about a refusal or a reconnect in its own framing. The four built-in
  services are modules under `src/services/` that reach the core only through
  that interface, which a test enforces; the daemon dispatches inbound
  connections, mux streams, resumable sessions and local dial sockets through
  the registry, and the shell's resumable dial with its fallback to `shell/0`
  became the base network's resumable dial for any service. A daemon can be
  started with other services, and a test registers one the daemon has never
  heard of. The services stayed in the core crate on purpose: as four crates of
  their own they grew the release binary by about 0.8 percent, because a
  release build copies each generic instantiation into every crate that uses
  it; as modules the binary is slightly smaller than before. Nothing on the
  wire, in the config files, in the service definitions or in command output
  changed; the received-a-file log line moved from the `fabric::daemon` target
  to `fabric::send_file`.
- **The `fabric-sync` companion owns file sync. The daemon no longer
  constructs a sync engine.** On every machine that takes this release the
  supervised companion, which already ran in standby, acquires the state lease
  and runs the engine the moment the new daemon grants it; the daemon keeps the
  remote `fabric/sync/1` listener, the `sync` permission gate, and the operator
  report, and reaches the engine over the local bridge. Nothing in
  `syncs.toml`, `peers.toml`, the durable sync state, or the service
  definitions changes. With the companion stopped, absent, or a different
  build, no file sync runs and nothing falls back: `fabric status`, `sync ls`
  and `doctor` say `runtime=unavailable` with the reason, a peer syncing toward
  the machine is told `unavailable`, and every other service runs normally. The
  embedded engine remains in the binary for the mixed-fleet matrix and for
  `FABRIC_SYNC_OWNER=embedded` measurements until it is removed.

### Added

- **Service logs say when each line was written.** The daemon and the
  `fabric-sync` companion now start every line they write to their service
  output with an RFC 3339 UTC timestamp. That covers each line of a multiline
  error and a failure at startup. An event in `service.err.log` can now be
  lined up with the other side's logs. Output that already went through the
  tracing appenders had timestamps and is unchanged.

- **The sync engine can run in the `fabric-sync` companion, behind both
  directions of the local bridge.** A daemon started with the companion as its
  sync owner constructs no engine: the companion acquires the state lease,
  watches the folders, and asks the daemon for every peer lookup and every
  outbound stream over the daemon's bridge socket; the daemon forwards each
  authenticated inbound `fabric/sync/1` stream to the companion's bridge socket
  as raw bytes. One nonce per daemon process authenticates both sockets, and
  the daemon hands it to the companion with its node id (the sync author) when
  the companion attaches. A daemon restart mints a new nonce; a running
  companion re-attaches within seconds and keeps its state. When the companion
  is stopped, absent, or a different build, the daemon serves everything else,
  `fabric status`, `sync ls`, and `doctor` say `runtime=unavailable` with the
  reason, and a peer that syncs toward the machine is told `unavailable` in the
  wire reply rather than left to read it as the network. The default owner is
  still the daemon's embedded engine; the companion path is selected by the
  daemon option (or `FABRIC_SYNC_OWNER=companion` for a measurement). The
  supervised `fabric-sync --standby` process already owns sync the moment a
  daemon grants it, so service definitions do not change.
- **A process-boundary test suite** runs the four-way mixed matrix (embedded to
  embedded, companion to embedded, embedded to companion, companion to
  companion: two-way change, delete, equal digests, no fallback), the lease
  passing to and from the companion, a stopped and an incompatible companion,
  a daemon restart under a running companion, a rejected reload, and the real
  `fabric-sync` process killed with SIGKILL mid-pass and recovering on restart
  with one owner. The permanent exec-pipe latency test runs a second time with
  the walk held in the companion, same bounds. An ignored Linux measurement
  compares content throughput, wire bytes, CPU, and peak RSS of the embedded
  and bridge paths over the same fixed window with real processes.

- **`fabric join <ssh-host>` pairs with a machine you can already ssh to, in one
  command and both directions.** It runs `fabric id` there over your own ssh
  (config, agent and prompts included), trusts that id here under the host's
  name, and runs `fabric add` and `fabric reload-peers` there for this machine.
  Nothing is copied but two public keys; what it writes is what the six manual
  steps wrote. `--allow` is what the far side lets this machine use (default
  `shell,exec`, what an ssh login already amounts to); `--grant` is what this
  machine lets the far side use (default nothing). A repeat without those flags
  keeps a known peer's grants on both sides. `fabric join --all` joins every
  named `Host` in `~/.ssh/config`, the list of machines a person has already
  named for themselves; several hosts can also be passed at once. A far side
  without fabric is reported with the install command. Exit code 1 if any host
  was not joined.

- **A change to a synced folder can be staged, reviewed, and published on
  purpose.** `fabric sync stage <target>` makes a staged copy under the fabric
  home, outside every synced folder, and records the published file's hash as
  its base. `fabric sync staged` lists staged files with their state, and
  `fabric sync publish` writes the reviewed bytes into the folder, refusing a
  file whose published version moved since it was staged unless `--force`.
  With the daemon running, a publish is one scan, one persist, and one
  reconcile per peer for the whole set. No build that has shipped can publish a
  staged file, because every daemon publishes only from the folder it walks
  and its own include globs.

### Changed

- **`fabric shell` comes back on its own after the remote daemon restarts or a
  laptop sleeps past the resume window.** A session the server refused to
  resume used to end the command with code 1 about 1.2 s after the restart, and
  the person retyped it. Now a shell that had answered is replaced in the same
  terminal: the client reports the refused resume, says `starting a new shell`,
  and announces the fresh PTY when it answers, 1.98 to 2.02 s after a restart on
  a two-daemon pair (3 runs). Input typed while disconnected is discarded and
  counted, never replayed into a shell with a different working directory;
  Ctrl-C while disconnected exits with 130; the replacement gives up after 5
  minutes. A session that never answered, or one lost after stdin closed, ends
  the command as before. Short losses still resume the same PTY in place, 0.53 s
  after a forced drop, unchanged. Daemon retry status lines now overwrite one
  terminal line with a carriage return instead of scrolling the session away.

- **The dormant `fabric/sync-ipc/1` local bridge now has a frozen contract.**
  Versioned, bounded control frames negotiate peer resolution, raw sync streams,
  status, shutdown, and structured errors. The socket is owner-only, verifies
  the local user and daemon-instance nonce, and applies no extra framing after
  a stream is ready. Production still uses the embedded sync engine.

- **`fabric doctor` now gives uncertainty a distinct exit code.** Code 0 means
  verified healthy, code 1 means a problem or setup remains, and code 3 means
  one or more checks are unknown with no known problem. Clap keeps code 2 for
  command-line usage errors.

- **The sync engine now has a process-neutral host boundary.** Its constructor
  receives only the sync config path, state root, author, transport, and
  cancellation token. Peer addresses and daemon state stay in the daemon
  transport. The embedded engine remains the production owner.

### Fixed

- **The installer no longer needs GitHub's API to find the latest release.**
  `curl … | sh` asked `api.github.com` for the latest release. The API allows
  60 unauthenticated requests an hour per network address, shared by every
  machine behind it, so on a network that had spent them the installer could
  not install anything. It now reads the tag from the `releases/latest`
  redirect, which is not metered, the same way `fabric update` has since
  0.2.13. It does this with curl, or with wget where there is no curl. A
  pinned `--version` still makes no lookup at all. The README says how to
  install or update to an exact version on a rate-limited network, including
  from a fabric old enough to ask the API itself.

- **A tunnel session ends when the service it carries is gone.** Suppose an
  exposed service restarts while the consumer at the far end keeps writing.
  The server could not write the replayed bytes to the dead socket, but it
  kept the session. Every resume then passed the handshake and failed on the
  same socket. The client resets its backoff on every handshake, so it resumed
  about ten times a second for as long as the consumer kept writing: for hours,
  on a live pair. A few of those ends counted against the shared peer
  connection, which was replaced as often as every 1.5 seconds. Each
  replacement cut every other stream on it, so a `fabric exec` in that window
  stalled with no output while a quick retry often went through. Now the
  server closes and forgets a session whose local endpoint is gone. The
  client's next resume is refused, the client closes its consumer's socket,
  and the consumer reconnects to the restarted service. A far side that stopped
  reading an attach stream ("sending stopped by peer") is now an expected
  detach, like a closed stream, and no longer counts against the shared
  connection.

- **`fabric exec` returns when the connection carrying its reply is lost.**
  The daemon joins a local command's socket to the peer's stream and, for a
  reply that must arrive whole, waited for both directions to finish. `fabric
  exec` keeps its request direction open until the exit status arrives, so
  when the connection was replaced or lost after the remote command had
  already ended, the reply side failed, the daemon kept waiting on the request
  side, and the command kept waiting on the daemon: the client stayed alive
  with no output until someone killed it. The daemon now closes the command's
  reply side when the reply fails and stops waiting on the request side, so the
  command says the peer closed the service before it returned an exit status
  and exits 1. A refusal still reaches the command whole, error and exit
  status included.

- **`fabric doctor` no longer fails because a roaming peer is away.** It
  already rated an away roaming peer, and a sync waiting on it, as healthy,
  but its version check could not ask the away peer for its build and called
  that unknown, which made doctor exit 3 and anything built on it report a
  failure. An away roaming peer's build is now information: doctor says it can
  be checked when the peer returns, leaves it out of the count of peers that
  answered, and exits 0. A peer that is reachable but does not say which build
  it runs, or whose reachability could not be tested, still needs attention.

- **`fabric update` no longer spends GitHub's API rate limit.** The latest
  release, its commit, and the direction of the change were three calls to
  `api.github.com`, which allows 60 unauthenticated requests an hour per
  network address, shared by every machine behind it. Machines checking on a
  timer used that up, and every check then failed with a bare `403 Forbidden`.
  The updater now reads the tag from the `releases/latest` redirect, the
  commit from the repository's Git ref advertisement, and orders releases by
  their version numbers. None of that is metered or needs a token. A request
  that does meet a used-up rate limit now says so, with the reset time,
  instead of leaving a person to read a 403 as a problem with their machine.

- **`fabric shell` puts the local terminal back when a session ends or is
  replaced, undoing what the session set and nothing else.** A program inside
  the remote shell that dies without cleaning up (an attach client whose daemon
  restarted, an editor killed mid-screen) leaves the terminal in front of the
  person in the alternate screen, reporting every mouse movement and window
  focus change as escape sequences, with the cursor hidden. The client cannot
  see that program die, but every byte that set those modes passed through it,
  so it now tracks the private modes a session sets and resets (alternate
  screen, bracketed paste, mouse and focus reporting, synchronized output,
  cursor visibility, application cursor keys and keypad, auto-wrap, origin
  mode), the application keypad and text attributes, and writes the matching
  resets when the session exits, when it is lost and a new shell replaces it
  (before the loss is announced, so the new shell starts on a clean terminal),
  on an error, and before re-raising a terminating signal. Termios was already
  restored exactly on every path and still is. A session that set nothing gets
  no bytes, and modes it cleared itself are not reset again.

- **`fabric exec` returns when the remote command exits, even if the command
  left a background process holding its output pipes.** The exec server waited
  for both pipes to reach end of file before reporting the exit status, so a
  command such as `sh -c 'something & exit'` kept the local client alive for as
  long as the background process lived: 5.08 s for a `sleep 5 &` against 0.06 s
  without it, measured live on 2026-09-16. The server now watches the child
  while it drains, and once the command has exited it forwards what the command
  left in the pipes, waits at most 200 ms more, and sends the exit frame. On a
  two-daemon pair the client now returns 0.23 s after a command that left a
  `sleep 15 &` behind, against 17.4 s before. The background process keeps
  running; only its later output is no longer the command's.

- **A network change now re-proves every held peer connection instead of
  trusting the endpoint's own online state.** After the debounced notice the
  daemon asks each peer whose shared connection it still holds to answer one
  echo within the three-second reachability deadline, and resets only a
  connection that does not, so the next stream redials with fresh path
  selection. `Endpoint::online()` says the endpoint reached a relay and nothing
  about the selected path to a peer, which is what a VPN coming up, a Wi-Fi
  switch or an interface change kills; before this, a silently dead path was
  noticed only by the QUIC path-idle timeout (64.6 s measured between two
  daemons) or by three failed 20 s peer probes. A connection that answers is
  kept, and a peer that refuses the echo by policy has answered over that very
  connection, so it is kept too; a peer with no held connection costs nothing, recent application
  traffic stands in for the probe, one reset per peer per minute is the bound,
  and the endpoint is never recycled from this check. Regression tests drive
  the rehome loop with scripted interface updates: a Wi-Fi switch whose peer
  stopped answering resets the held connection within the deadline without a
  recycle, and a VPN coming up leaves a connection that still answers alone.

- **A file written into a synced folder during the entry's first sync is no
  longer missed.** The engine armed its file watcher only after the first sync
  returned, and that sync scans and then reconciles over the network, which
  takes hundreds of milliseconds. A write landing after the scan and before
  the watcher existed was recorded by nothing, and a clean periodic tick does
  not scan, so the file stayed unpublished until an unrelated event. The
  watcher is now armed before the first sync, so such a write is one queued
  edge and is scanned as soon as the first sync returns. This was the restart
  phase of the staged-file slice test failing at its 10 s window in 4 of 5 CI
  attempts on one day and about half the time on one machine; a deterministic
  test now parks the first reconcile, writes during it, and requires the file
  to be published within 5 s.

- **A tunnel session that ends because both sides finished no longer counts
  as an attach failure.** A consumer that opens one short TCP connection per
  request through a `fabric dial` listener makes each request a tunnel session
  that ends within a second. Both daemons counted that end as a failed attach
  on the shared peer connection, and the third one closed the connection with
  `repeated tunnel attach failures`. On a live two-machine pair that was a
  replacement every one to four seconds, 52 in the hour 07:12Z to 08:11Z on
  2026-09-11 as seen from one side. Each replacement failed sync sessions in
  flight, defeated the liveness-probe skip that recent traffic earns, made a
  health check report a peer's sync stopped while its own peer check said the
  peer was reachable, and the reconnect storm around it took each machine's
  validation log from about 12 to about 25 MB per day. An expected detach is now the session ending, not
  the transport failing. A transport that ends under a live session, a hello
  that never arrives, and a timed-out connection still count. Two daemons
  running six one-request sessions now keep the same connection with zero
  counted failures.

- **A local rename can no longer leave both the old and the new path present
  on every peer.** A sync pass materialized with a disk view it captured before
  its peer step. An inbound session that ran during that step had already
  written the peer's file to disk, so the view lacked it, and a rename landing
  between the post-peer scan and its materialization read as a file this
  machine never had. The old path was written back and the delete was never
  recorded. Every materialization now protects exactly what the scan before it
  saw, and the function that materializes no longer accepts a caller's view.
  The same rule stops a file created and removed inside one pass or one
  inbound session from coming back. Issue #175.

- **`fabric doctor` no longer calls an unverified peer build current.** An
  unreachable peer now makes the build check `unknown`, including a roaming
  peer. The closing summary counts that unknown result as needing attention.

- **A second sync engine can no longer open the same durable state.** The engine
  holds an operating-system lease under the sync state root for its complete
  lifetime. A competing owner fails before it reads state or starts a watcher.

- **A sync folder walk no longer stalls unrelated Fabric streams.** Scan,
  materialization, JSON encoding, metadata checks, and persistence now run on
  Tokio's bounded blocking pool without holding the live node or disk locks.
  In a one-worker, five-second pipe window with repeated 500 ms walks, maximum
  delivery delay fell from 1.195 seconds to 16.9 ms. The source maximum stayed
  below 10.5 ms in both windows.

- **Fabric commands no longer replace the formatting in `peers.toml`.** Add,
  remove, policy, and Git remote changes update only the affected entries.
  User comments, spacing, order, unknown fields, and an edited or removed file
  header remain. This preserves newer fields when an older Fabric rewrites a
  mixed-fleet configuration.

- **A failed tunnel no longer reuses one bad shared connection forever.**
  Fabric counts post-admission attach failures on the exact current connection.
  Three consecutive failures replace it. Only sustained application progress
  clears the count. Status separates current connection health from durable
  lifetime session totals.

- **A sync pass no longer clones the complete final manifest and observed map
  only to compare them with its baseline.** The pass keeps the required
  baseline across the unlocked peer step and compares the final state by
  reference.

- **Forwarding a peer's change no longer invalidates the watcher receipt for
  the same bytes.** Forward work now has a generation separate from disk
  mutations. A successful pass settles only the forward work it observed at
  its start, and the periodic tick still recovers a missed wake.

- **Linux no longer treats Fabric's own atomic materialization rename as an
  external tree change.** The watcher pairs the vanished `.fabric-tmp` path
  with its final path and verifies the final file against the committed daemon
  fingerprint. Unpaired renames and external replacements still schedule a
  normal scan.

- **A converged materialization pass no longer clones every present manifest
  path before it checks for work.** The pass borrows unchanged entries and
  defers only local edits or deletes that must change the manifest. The final
  concurrent-edit and delete guards keep the same behavior.

- **A complete sync scan no longer stores an extra copy of every file path only
  to prove absence.** A complete walk proves that an unscanned path is absent.
  The scan now retains auxiliary path evidence only for directories and paths
  it could not inspect completely. Unreadable and unsupported paths remain
  unknown, so the lower allocation cost does not weaken delete safety.

- **The Linux daemon returns allocator-retained pages without recycling its
  endpoint.** Each new 128 MiB RSS growth step calls `malloc_trim(0)` on glibc.
  The trim does not free live allocations or interrupt sessions. Fabric reports
  the first routine success, then writes a 30-minute summary. Failed or
  unavailable trims and missing follow-up samples still report immediately.

- **A stalled inbound sync session cannot hold an entry guard forever.** The
  daemon ends an incomplete inbound wire session after 30 seconds without I/O
  progress. A progressing transfer can run longer. Timeout releases the scan
  and materialization guard.

- **A disconnected `fabric exec` caller cannot leave its remote child alive.**
  The server now detects client EOF while the child runs or waits. It kills the
  child when the session ends, even when the child produces no output.

- **`fabric restart` cannot replace a supervised daemon with an unmanaged
  process.** If the selected default home has an installed launchd or systemd
  service, the command refuses before it schedules a helper and names the
  correct native restart command. If service ownership cannot be read, it also
  names the native status command that diagnoses the check. An unsupervised
  daemon remains restartable.
  Shell and exec policy comes back from `peers.toml`, and the restart test proves
  both capabilities in both traffic directions.

## [0.2.1] - 2026-09-03

### Added

- **A roaming peer can stay away without disrupting the rest of the mesh.** Set
  `roaming = true` on a peer in `peers.toml`. The default stays `false`. Fabric
  still probes and syncs with an away roaming peer, so it detects the peer's
  return. Failed attempts do not start recovery or increase failure counters.
  Status, doctor, and sync output report the peer as away. The daemon logs only
  the away and returned transitions.

  A peer can have a different local name on each machine. The same NodeID can be
  `laptop` on one machine and `travel` on another. The roaming setting follows
  the NodeID's peer entry, not its local name.

- **Peer traffic shares one multipath connection.** Fabric carries each Git,
  sync, shell, exec, send-file, echo, and exposed-service session as a stream on
  one authenticated connection per peer pair. Simultaneous cross-dials select
  one connection and close the duplicate. Mux version 2 exchanges endpoint
  generations before it registers the connection. A newer generation replaces
  stale cached state without a daemon restart. A peer that does not support
  `fabric/mux/2` uses the existing direct service protocol until both builds
  support mux version 2. Other connection failures do not cause a downgrade.
  New servers continue to accept old direct-protocol clients.

- **Persistently slow paths recover without a daemon restart.** The peer health
  loop records every selected path and its RTT. It redials a shared connection
  after three samples exceed both one second and eight times that path class's
  baseline. A generation change resets the evidence. A 60-second per-peer
  cooldown prevents redial storms. Recent application traffic skips a redundant
  liveness probe.

- **Git remotes work through Fabric.** A `fabric://<peer>/<remote>` URL uses
  Git's smart protocol over an authenticated Fabric connection. The host checks
  an exact per-repository read or write grant before it starts `git
  upload-pack` or `git receive-pack`. The installer and updater install the
  `git-remote-fabric` helper link. Session limits, a ten-second first-answer
  deadline, separate stderr framing, and child cleanup bound the service.

- **The executable bit is replicated.** Fabric now syncs the attributes git
  syncs. A file arrives executable if it was executable at its origin, applied
  before the atomic rename so it is never briefly visible with the wrong mode.

  The live case: the synced catalog holds fabric binaries, and they arrived
  without the bit and could not be run until somebody chmod-ed them by hand.

  **Divergence from git:** a `chmod` on an ALREADY SYNCED file does not
  propagate. Git propagates one, because a mode change rewrites the tree object
  and is a real commit. Fabric does not, for the reason below. A NEW file
  carries its mode correctly, which is the case that actually bites.

- **Symlinks are skipped out loud.** A skipped symlink now says so, and says
  that git tracks symlinks and fabric does not yet. Previously it was skipped in
  silence. Fabric still does not sync them: a symlink is a different kind of
  manifest entry rather than a file with a flag.

### Known limitation

- **Fabric cannot propagate a metadata-only change. One cause, two symptoms.**
  `SyncNode::local_write` returns early when the content hash is unchanged, and
  that early return is what makes applying a peer's content echo-free. So any
  change that alters no bytes never advances a logical version, and a change
  that does not advance a version never crosses the wire.

  1. *A heartbeat is invisible.* Rewriting the same bytes with a new mtime does
     not propagate, so a replica keeps the older timestamp. A consumer must not
     read a replica's mtime as an activity signal.
  2. *A chmod is invisible.* `chmod +x` on an already-synced file changes no
     bytes, so the new mode does not propagate.

  Both are the same defect. Fixing either symptom alone does not touch the
  cause. Closing it needs a local metadata-only change to advance a version
  while a received one stays inert, which puts an asymmetry into the exact
  mechanism that prevents infinite echo — a core engine change.

### Changed

- **Peer permissions use a strict allow list.** An omitted or empty `allow`
  field in `peers.toml` denies every service. The machine-level shell and exec
  gates still apply. The daemon starts with an empty list so an operator can
  inspect and migrate the configuration with `fabric peers make-explicit`.

- **The updater refuses an older or unrelated release by default.** It names
  both versions and leaves the installed binary unchanged. An operator must
  pass `--allow-downgrade` to replace it explicitly.

- **Durable connection totals now include their window and roster context.**
  `fabric status` prints when the cumulative telemetry window started. It keeps
  that start across daemon restarts. An unreadable or incompatible snapshot
  prints its reset reason. A legacy snapshot with no recorded start says that
  the start is unknown instead of inventing one. Session and path rows mark a
  retained telemetry peer as `[not in peers.toml]` when the current allow-list
  no longer contains it. A retired peer's historical retry total therefore no
  longer looks like current dial activity.

- **Tunnel writers cannot miss a session-state wake.** The writer and buffer
  wait loops create their notification futures before they inspect session
  state. Data or acknowledgements that arrive between the state check and the
  wait now wake the loop. A recovered live tunnel no longer stalls after it
  carries its first replayed payload.

- **The scan cache is keyed on local disk facts, not on the replicated
  manifest.** The cache reused a recorded hash when size and mtime matched what
  the *manifest* held — but the manifest crosses the wire, so a local caching
  decision was made from a value another machine chose. Two contending entries
  of equal size could collide on size plus mtime, and the cache then reported
  content the file did not hold. That was the permanent three-node divergence.

  A separate, never-transmitted `scan_cache` now records what this machine
  observed on its own disk. It is deliberately not merged into the `observed`
  receipt: that receipt decides whether a missing path becomes a tombstone, and
  a tombstone crosses the wire, so loading a performance concern onto it would
  repeat the original mistake mirrored. The cache is filled only from real disk
  reads, never from a requested value, so a filesystem that truncates cannot
  make it miss forever. Absent in an older state file, where it warms on the
  first scan.

- **`FileMeta.mtime` is documented as informational and is never applied.**
  Fabric records a modification time, sends it, and does not write it to a
  materialized file, because git does not track mtime. The field is retained
  rather than removed: it has no serde default, so removing it would break
  parsing on any peer that has not upgraded.

- **`fabric status` reports per-path probe latency.** The daemon had measured a
  round trip and a path class on every liveness probe since the connection
  telemetry landed, and there was no way to read it but to parse
  `telemetry.json` by hand — the exact grepping those counters exist to end.

  A new `paths` block reports, per peer and per path, the share of probes, the
  sample count, and the exact mean and maximum. The busiest path is listed
  first, because which path a peer spends its time on is usually the finding.
  On a real mesh this makes the roaming signature legible at a glance: a peer
  with a stable address holds a direct path 99% of the time, while a peer behind
  a moving address sits on the relay 78% of the time and its direct path is no
  better on average and more than twice as bad at the tail.

  A peer is listed on probe evidence alone, so a healthy peer that has never
  dropped a session still shows its paths — unlike the `sessions` block, which
  is keyed off losses.

  `mean` and `max` are exact rather than bucketed, and percentiles are
  deliberately not reported: the latency buckets double in width, so around
  50–200ms two genuinely different paths fall in the same bucket and print
  identical percentiles, hiding the difference the table exists to show.

  This reports facts and reaches no verdict. Nothing labels a path degraded and
  nothing changes routing.

- **Fabric deletes its own old logs.** The daemon wrote one validation log per
  day and never removed any of them, so the directory grew without limit for as
  long as the daemon ran. One machine had accumulated **2.4 GB across 20 daily
  files**, with a single noisy day reaching 587 MB. Nothing in the tree
  implemented retention, pruning, or a maximum age.

  The most recent **45** daily logs are now kept and older ones are deleted.
  Forty-five is derived from the job rather than rounded: retention has to
  outlast a month away from the machine so a fault in the first week is still
  readable on return, plus margin for the gap before anyone looks. At the
  observed 8.8–10.3 MB per day that is roughly 420 MB.

  `FABRIC_LOG_RETENTION_DAYS` overrides the count; `0` disables deletion and
  restores the old unbounded behaviour. An unparseable value falls back to the
  default rather than to unbounded, because failing open on an unattended
  machine is the worst outcome. The resolved value is recorded in the
  `diagnostic_logging_init` line.

  This bounds the file count, which is what stops indefinite growth. It does not
  bound bytes — a single day has reached 587 MB — and capping that is a question
  about log volume, not retention. Logs written before this bound are not
  reclaimed; that is an operator's call.

### Fixed documentation

- **Two README statements that decided operator actions were false.** The
  policies section said catalog "never deletes on a peer" and that "a local
  deletion is restored"; catalog has propagated deletes since August 2026 and
  `tests/sync_slice.rs` pins it. Two operational choices on 2026-08-29 were made
  the wrong way on the strength of that sentence. The service section said "the
  default memory ceiling is 1 GiB"; no ceiling is set unless `--memory-max-mb`
  is passed, and `src/service.rs` pins that too. Both now say what the code
  does, and say what they used to say so a reader with the old sentence in
  their head knows it changed. Finding 15 of the 2026-08-29 review.

- **The detached replay buffer is capped, and the retention docs said it was
  not.** They claimed the buffer had no cap of its own, that a runaway remote
  shell would retain roughly 17 MB across a 15 minute window, and that the
  detached TTL was therefore the only backstop against such a process. Measured
  directly, all three were wrong.

  A detached session is never acknowledged, so its reader waits for buffer space
  that never frees and stops at `MAX_BUFFERED_BYTES`, currently 4 MiB. A runaway
  producer pins at exactly 4 MiB and stays there while the remote process blocks
  writing to its own PTY. Retention is bounded per session no matter how long
  the window is, and in aggregate by the server session cap — 256 MiB at the
  default of 64 sessions.

  Backpressure is the backstop against a runaway remote process; the TTL bounds
  how long a session lives, not how much it holds. This matters beyond accuracy:
  the "no cap" claim was the stated reason not to raise the detached TTL
  further, and that reason does not hold. A test now pins the bound so the claim
  cannot drift back.

### Added

- **Legacy peer permissions can become explicit without narrowing access now.**
  `fabric peers make-explicit` reads the running daemon's live exposures, adds
  the five built-in service names, and writes that list to every peer whose
  `allow` field is absent. Persisted and ephemeral exposures are both included.
  Existing explicit lists stay unchanged. Access available now stays available;
  a service exposed later becomes opt-in instead of being granted silently.

- **A new unreachable exposure says so at creation time.** After `fabric expose`
  succeeds, it warns when every trusted peer's explicit list denies the service.
  The one-line warning names the peers that need the service added. The warning
  does not refuse the exposure.

- **Durable connection telemetry.** `fabric status` now reports, per peer, how
  many times a session lost its transport, how many came back, how many gave
  up, and how long the reconnect took. The counters persist in
  `<state>/telemetry.json`, so they survive a daemon restart.

  Fabric already logged a line for each loss, reconnect attempt, and resume. A
  line reconstructs one incident by hand and cannot answer whether resumption
  works in daily use, because the answer needed a grep over megabytes of log
  and died at the next rotation. Three things the log could not report are now
  recorded: a durable count, the measured total reconnect time (the log carried
  the backoff delay before the next attempt, which is a different number), and
  the path in use beside each loss and each resume. "It came back" and "it came
  back on the relay" are different outcomes.

  The liveness probe also keeps what it measures. It computed a round trip time
  and a path on every probe and discarded both, so comparing the direct path
  against the relay meant parsing days of log text. Latency is now summarized
  per peer and per path in bounded histogram buckets, which keeps the cost flat
  on a daemon that runs for weeks. Nothing reads these numbers to make a
  routing decision yet; this change only stops throwing them away.

- **Production sync scan ledger.** `fabric sync ls` and its JSON form now expose
  per-entry monotonic full-scan, exact-noop inbound, and guarded-inbound
  transaction counters. Operators can prove scan-free convergence and the
  expected guarded scan transaction without relying on test-only instrumentation
  or CPU inference.

- **Truthful sync status.** `fabric sync ls` now reports logical Present,
  Tombstone, and observed-on-disk counts plus explicit missing, unexpected, and
  content-mismatch drift. `fabric sync ls --json` provides the same state as a
  stable machine-readable array.

- **Safe st2 catalog sync recipe.** The README now provides a copy-pasteable,
  two-entry positive allow-list for declarations and bus data, with explicit
  machine-local PTY/runtime exclusions and an ordinary resource/message
  propagation check. A provisioning test executes and locks the documented CLI
  and resulting policy/include semantics.

- **Deterministic CI stability gate.** Pull requests and main pushes now run
  library/model tests, explicit two- and three-machine temp-folder simulation,
  provisioning, real-iroh sync/restart, and the serial local multi-node daemon
  slice under bounded timeouts.

- **`fabric exec <peer> -- <cmd...>`** — non-interactive remote command
  execution: run a command on a trusted peer with no tty, stream its stdout and
  stderr back on separate streams, and exit with the remote command's exit code.
  The scriptable counterpart to `shell`. Security mirrors `shell` and is
  **default-deny per machine** (`allow_exec`, opt-in via `--allow-exec` on
  `up`/`daemon`/`service install`), under a separate ALPN (`fabric/exec/0`) so
  allowing exec never implies shell. `fabric status` now reports `exec allowed`.

### Removed

- **The fixed 300 MiB endpoint-recycle limit.** The daemon used to recycle its
  iroh endpoint whenever RSS crossed 300 MiB. The memory was never in the
  endpoint, so recycling did not reclaim it and simply ran again: one machine
  logged 1,206 threshold crossings, 645 recycles, and 599 that its own follow-up
  sample recorded as ineffective. Every recycle tore down live shell and tunnel
  sessions, which is how a held remote shell died mid-session. RSS is now
  observed and reported on each new peak, and nothing interrupts the daemon for
  memory alone. A fixed number also cannot know a healthy working set for a
  given network size; if memory grows, that is now an operator's call.

- **The default memory ceiling in generated services.** `--memory-max-mb` is
  unset by default, so a generated systemd unit carries no `MemoryMax` and a
  generated launchd plist carries no resident-set limits. On Linux `MemoryMax`
  is a hard kill and on macOS `ResidentSetSize` biases the kernel to reclaim
  from Fabric first, and neither was justified while a healthy working set is
  unmeasured. An operator who has measured one can still declare it.

### Changed

- **Detached shells are retained for 15 minutes, not 60 seconds.** A held remote
  shell now survives a closed lid over lunch; previously it did not survive a
  coffee break. The number comes from measured cost rather than taste: an idle
  detached session buffers 0 bytes across a full window, so holding one costs a
  session struct and a PTY process and nothing that grows with time. A session
  still producing output is bounded too: the replay buffer stops at 4 MiB, so
  retention does not grow with the length of the window. Past the window the
  behaviour is unchanged and already proven: the client reports `remote shell
  could not resume`, names the expired session, and exits non-zero.

- **Release archives have an enforced one-file contract.** Each platform tarball
  must contain exactly one member named literal `fabric` (not `./fabric`), and
  the lockout-safe upgrade runbook verifies that shape before extraction.

- **Sync publishers must stage outside the synced folder.** The file-sync
  documentation now makes explicit that every watcher-visible path matched by
  an entry is a durable logical key. Temporary, backup, and partial files must
  be assembled outside the configured sync folder before only canonical final
  paths are moved into place; a matching sibling temp name under `catalog`
  policy is propagated and restored like any other catalog key.

- **Equal-version sync conflicts preserve updates.** Higher logical versions
  still always win, but at the same version a Present update now wins over a
  Tombstone delete before deterministic author/content-hash tie-breaking. A
  later delete advances its logical version and wins normally.

- **Roaming self-heal.** The daemon now actively echo-probes each trusted peer
  (`FABRIC_PEER_HEALTH_SECS`, default 20s) and, on repeated failures, drives
  recovery (drop tunnels → iroh `network_change()` re-discovery → endpoint
  recycle) — so a peer that roams to a new network no longer stays unreachable
  both ways until a manual daemon restart. Previously the daemon only reacted to
  *local* network changes and never checked per-peer reachability. Each probe
  also emits latency + direct/relay telemetry.

### Fixed

- **Repeated short tunnel drops no longer retain a 15-second retry delay.** A
  valid tunnel Hello resets the old outage backoff. Five 200-millisecond drops
  now resume within a fresh three-step retry budget after the path heals.
  Temporary tunnel blocks remain retryable, while ACL denials remain permanent.

- **A delete now requires affirmative absence.** A scan distinguishes a present
  file, a path absent from a completely read parent directory, and a path whose
  state is unknown. Only the second state becomes a tombstone. An unreadable
  file or directory no longer stops the whole entry, and skipping it cannot
  turn it into a delete.

  A file over 512 MiB is present but not syncable. Fabric does not read or hash
  it, does not overwrite it during materialization, and reports its path under
  `scan_issues`. If the file is later deleted, a complete parent scan still
  proves that delete and propagates it normally.

  `fabric doctor` also distinguishes a missing remote sync entry and residual
  size-limit errors from an unreachable peer. These states need a configuration
  or file change; waiting for the network cannot fix them.

- **Include globs are now a receive-side boundary, not only a scan-side one.** A
  node adopted every winning entry a peer sent, whatever its own include said, so
  a host with a broad include (or a mistaken `["**"]`) had its machine-local
  files taken into every peer's manifest and relayed onward across the mesh. The
  README always said includes were the boundary; the code enforced it only on the
  scan. `adopt_from_peer` now refuses a path outside the node's include, so it
  never enters the manifest and never crosses the wire to a third peer. This is
  the receive half of the same defect whose delete half was finding 2. Finding 8
  of the 2026-08-29 review.

  Kept distinct from loading a node's OWN durable state, which still adopts every
  path it already held even outside a narrowed include, because that record is
  the node's, not a peer's. **Behaviour change:** two peers whose includes differ
  no longer converge on the excluded paths (which is the point), and widening a
  receiver's include now re-adopts the newly-included paths from a peer on the
  next reconcile rather than materialising them from a manifest it had already
  taken.

- **`send-file` streams instead of holding the whole file in memory on both
  daemons.** The sender read the file whole with `std::fs::read` and the receiver
  allocated `header.len` bytes up front, so a 1.5 GiB transfer cost about 1.5 GiB
  of resident memory on each daemon at once; on a host with a memory ceiling that
  is enough to kill the daemon mid-transfer. Both sides now stream the body in
  bounded chunks (`tokio::io::copy`), and the receiver writes straight to its
  temp file, so neither allocates against the file size. The wire format is
  unchanged, so a streaming build and an old build interoperate. A transfer that
  ends short of its declared length is refused and leaves no file. Finding 7 of
  the 2026-08-29 review.

- **`fabric doctor` reports whether the service is ENABLED, not just that its
  unit file exists.** It read `service_installed` from the unit file's presence,
  so a service disabled during an incident with its unit left in place said
  "installed and managed by the OS" — and after a reboot no daemon started. The
  CA trust check was fixed for exactly this mistake; the service check was not.
  Doctor now queries the manager (`systemctl --user is-enabled`, or whether
  launchd has the label loaded) and reads three states: enabled, present but not
  enabled (a problem, because a reboot leaves no daemon), and not installed.
  Finding 10 of the 2026-08-29 review.

- **`fabric doctor` on a non-default home asks the right daemon which build a
  peer runs.** Doctor shells out to `fabric exec <peer> -- fabric --version`
  without `--home`, so `fabric --home X doctor` asked the DEFAULT daemon about a
  peer only the X daemon knows and reported `unknown peer`. The flag a person
  typed does not reach the child unless doctor carries it. It now passes
  `--home` before the `exec` subcommand. Finding 12 of the 2026-08-29 review.

- **A lost network monitor no longer shuts the daemon down.** `serve()` runs
  every background loop in one `select!` and ends when the first returns, so a
  loop returning `Ok` shuts the daemon down. When the OS interface watcher
  disconnected (a netlink or route-socket error, or a sleep/wake), the roaming
  rehome loop printed "network monitor stopped; roaming rehome disabled" and
  returned `Ok` — so the daemon exited with code 0, which neither supervisor
  restarts (launchd `KeepAlive.SuccessfulExit=false`, systemd
  `Restart=on-failure`). The daemon stayed down until a person noticed, and the
  one log line blamed roaming rather than the exit. The loop now parks until the
  daemon is cancelled, exactly like the monitor-unavailable-at-startup branch
  already did; only roaming rehome is lost, and shell, exec and sync keep
  serving. Finding 9 of the 2026-08-29 review.

- **`fabric update` no longer rolls a good build back when systemd fires the
  restart late.** The update schedules the restart at +3s and a verifier at +12s
  that waits 45s for the new version and reinstalls the previous binary if it
  does not appear. The verifier's timer set `AccuracySec=1s`; the restart's did
  not, so systemd (default `AccuracySec=1min`) could batch the restart up to a
  minute late while the verifier fired on time, saw the old daemon for its whole
  window, and rolled the update back — cleanly, with the only record in the
  journal. The restart timer now sets `AccuracySec=1s` too, so the two delays
  keep the order they encode. Finding 6 of the 2026-08-29 review. Linux only.

- **The tombstone sweep no longer forgets a tombstone in the pass it arrived.**
  The sweep stamps a tombstone the first time it is seen expired and demands an
  ack from every peer after that stamp. Stamps are whole seconds, and one pass
  can reconcile a peer, adopt an already-expired tombstone, and sweep inside the
  same second, so `acked >= held_since` read `T >= T` as proof and forgot the
  tombstone before that peer was sent it. The peer still held the file, handed
  it back on the next pass, and the cycle repeated silently. The gate is now
  strictly later, which with whole seconds means a later pass. Finding 5 of the
  2026-08-29 review. The sweep is opt-in (`FABRIC_TOMBSTONE_SWEEP_DAYS`) and off
  on the fleet, so nothing live was affected.

- **A sync entry that names a peer not in `peers.toml` says so instead of
  reporting healthy.** A selector that matched no peer was dropped without a
  record. The engine looped over the peers that did resolve, recorded nothing for
  the one that did not, and `fabric sync ls` and `fabric doctor` both called the
  entry clean and syncing with every peer while two machines silently stopped
  converging. A typo in `syncs.toml` did it from day one; renaming a peer with
  `fabric add` did it the moment after. Finding 3 of the 2026-08-29 review.

  The entry now reports the selector under `stopped=` with the reason `unknown`,
  next to `denied` and `unreachable`, and doctor names the file to fix. A
  wildcard entry on a machine that trusts no peer reports `*:unknown`. A stopped
  state also no longer outlives its peer: a peer removed from `peers.toml` drops
  out of `stopped=` on the next pass instead of keeping its last verdict.
- **The daemon no longer holds every version of every synced file in memory
  until restart.** The content store only grew: `local_write` and the wire
  receive path inserted, and nothing removed. Every superseded version of every
  file in every entry stayed resident. Finding 4 of the 2026-08-29 review, and a
  sufficient cause for the 2.52 GB resident size recorded on a Mac on 19 August.

  The store is now bounded by the manifest: a blob stays while some Present
  entry names its hash and goes when none does, after a local write, a local
  delete, an adopt, or a reconcile. A peer can only ask for a hash it adopted
  from this manifest, so nothing a peer can request is dropped.

  Measured on two release-build daemons on one machine, one 5 MB file rewritten
  40 times over 82 s: before, the writer grew by 206 MB and its peer by 203 MB;
  after, by 25 MB and 15 MB, and both report `content_bytes=5000005`, the live
  file. `fabric sync ls` now prints `content_bytes`, which is the number that
  would have said so on 19 August.

- **A dial to a peer that cannot be reached no longer holds its permit after the
  consumer leaves.** Every local connection to a dial socket, and every `shell`
  and `exec`, holds one of 32 dial permits for the life of its session. A session
  whose peer never answered had no remote output, so the only thing that could
  discover its consumer had gone (a failed local write, issue 51) never fired. It
  retried for ever with the permit held. Thirty-two such connections, which a
  roaming peer that is asleep produces for free, made every new `shell`, `exec`
  and dial on the machine wait with no error while `status` and `ping` stayed
  green. Only a restart cleared it. Finding 1 of the 2026-08-29 review.

  A session whose local input has ended now asks the kernel once a second whether
  anybody still holds the other end, with a zero-length write. A consumer that
  closed both directions fails it and the session ends at once, in whichever
  state it was in: waiting to retry, mid-connect, or attached to a silent peer.
  A consumer that half-closed and is waiting for output passes it and is served.

  `fabric status` now prints `dial handlers N/32 in use`, which is the number
  that would have said what was wrong.

- **A path outside an entry's include is no longer deleted on every peer when
  it is deleted locally.** Narrowing an include was already safe on its own:
  the scan refuses to treat a path that left the include as a delete. But
  materialization still recorded every manifest path it found on disk as
  observed, include or not, so the excluded path stayed protected. The pass
  after an operator deleted it locally saw "protected and not on disk", wrote a
  tombstone at a higher version, and every peer deleted its copy. This is
  finding 2 of the 2026-08-29 review, and the same class as the 2026-08-25
  loss, one function later. `materialize_tracked` now consults the include
  globs the way the scan does.

  **Behaviour change:** a machine no longer WRITES a path its own include does
  not select, and it no longer applies a peer's tombstone for one. Such a path
  is left exactly as the operator left it. It stays in the manifest, so
  widening the include later materializes it on the next pass without a resend.
  Previously the receiver wrote the file and never scanned it, which is exactly
  the protected-but-excluded shape above.

- **Mixed-version shells no longer fail on the first frame.** `fabric/shell/0`
  is a wire contract with every released Fabric and carries one-shot raw
  framing only; the resumable shell moved to its own `fabric/shell/1` ALPN.
  Previously the resumable path reused the legacy ALPN, so an older peer met
  tunnel framing it could not parse, rejected the first `SERVER_OUTPUT` frame as
  an unknown tunnel frame, and reconnected forever. A client that cannot
  negotiate shell/1 now falls back to shell/0, so upgrading one host at a time
  works. Signal exits restore the caller's exact terminal settings.

- **One absent peer no longer recycles the shared endpoint.** Peer health probes
  the whole round before recovering anything, so a roaming peer that is simply
  away neither drops everyone's tunnels nor escalates to a global endpoint
  recycle while other peers are answering.

- **Endpoint recycles no longer kill live sessions.** A recycle is refused while
  shell or tunnel sessions are attached; a session dying mid-command is worse
  than whatever prompted the recycle. Detached-but-resumable sessions do not
  pin the endpoint.

- **Shell recovery is visible in the daemon log.** Connection loss, reconnect
  attempt with its delay, and resume or failure are logged with the peer and
  endpoint generation. The log previously showed the drop and nothing about
  getting the session back.
- **Converged periodic syncs no longer hash the full tree twice.** An inbound
  peer whose manifest exactly matches the local node can bypass both folder
  scans when the local content store is complete. Differing manifests, missing
  content, and every potentially mutating reconcile retain the guarded
  pre-merge and completion scans that protect local archive/delete intent.


- **Inherited catalog tombstones no longer leave folders divergent.** Under
  catalog policy, any surviving physical copy now advances an inherited
  Tombstone to a higher Present version and supplies its content over the wire,
  converging every materialized folder and persisted restart. Bus policy keeps
  its existing delete semantics and removes the same stale bytes.

- **macOS startup no longer blocks forever in CoreWLAN.** The optional Wi-Fi
  transmit-rate lookup is now bounded to 250 ms and cached per interface; a
  wedged synchronous CoreWLAN XPC request falls back to unknown speed without
  preventing iroh or Fabric's control socket from binding. Repeated network
  refreshes cannot spawn duplicate blocked workers. The launchd install path
  also uses non-destructive `kickstart`, avoiding a readiness race that killed
  the PID created moments earlier by `bootstrap`.

- **Linux file reads could self-trigger an unbounded sync storm.** Linux
  inotify reports file opens as access events; treating every watcher event as
  a mutation meant Fabric's own scans could wake all peers again. Watchers now
  forward only create/modify/remove events, continuous write streams are
  coalesced into bounded two-second windows, queued inbound no-op sessions
  reuse a durable pre-merge scan, and sync-accept path snapshots are sampled
  1-in-128 in the default validation log. A Linux read-vs-write regression and
  a three-node, 2,000-file continuous-mutation stress gate cover the recovery.

- **Repeated `fabric exec`/`shell` calls exhausted daemon file descriptors.**
  Replacing a command's deterministic local dial socket removed its pathname
  but left the old listener task and file descriptor alive. The daemon now owns,
  cancels, and joins each replaced accept loop while allowing already-accepted
  sessions to finish, and deterministically closes all dial listeners on
  shutdown.

- **Bus archive/delete intent lost to an inbound reconcile.** An atomic local
  rename could remove an inbox file while Fabric's filesystem watcher was still
  inside its 150 ms debounce window; an inbound sync in that gap could
  materialize the stale Present entry and undo the archive. Inbound sessions now
  carry an explicit last-observed disk receipt across reconciliation, durably
  record local changes before merging, and guard final materialization. This
  preserves deletes in both pre-merge and post-scan races while still accepting
  genuinely new remote files, without deadlocking simultaneous peer syncs. The
  manifest and observed-disk receipt are committed together in one authoritative
  state file, so the same guarantee survives daemon restarts and time spent with
  a sync entry disabled.

- **Peer-config split when the daemon runs with `--home <default-root>`.** The
  managed service always launches the daemon as
  `--home ~/.local/share/fabric`, which made it read `peers.toml` from under that
  `--home` while the interactive CLI reads `~/.config/fabric/peers.toml`. A
  default-home `fabric add` then migrated peers to the config dir and removed the
  in-`--home` copy, silently leaving the daemon with **zero peers**: `ping`/
  `status`/`shell` still worked (in-memory allow-list) but every **dial** failed
  with `unknown peer` — taking down consumers like `st sync` (endless
  `fabric pull failed … re-dialing`) with a real lockout risk on peers with no
  fallback access. An explicit `--home`/`FABRIC_HOME` equal to the default state
  root now resolves peers/config exactly like the no-argument default; a
  genuinely different `--home` keeps the isolated config-under-root layout. See
  the new [Troubleshooting](README.md#troubleshooting) note.

## [0.2.0] - 2026-07-20

### Added — `fabric sync` (generic file-sync primitive)

fabric now owns file sync: a declarative, daemon-managed, fs-watched primitive
that keeps a folder converged with trusted peers over iroh.

- **`syncs.toml`** — a new authoritative, hand-editable, reload-able config file
  (sibling of `peers.toml`). Each `[[sync]]` entry is
  `{name, folder, peers, policy, include?}`. `name` is the shared logical key
  (same name on two machines = the same sync); `peers = "*"` follows the
  `peers.toml` allow-list; `policy` is a preset (`catalog` or `bus`); optional
  `include` globs scope which files sync.
- **Reconciliation core** — versioned per-file state with newer-wins (Lamport
  version + deterministic author tie-break, never a wall clock). Merge is a
  semilattice join (commutative/associative/idempotent), so convergence and
  echo/loop-freedom are structural, proven by property tests.
- **Policies** — `catalog` = union + newer-wins + never-delete-on-peer + no-sweep
  (a local delete is restored; decommission is expressed as an edit). `bus` =
  union + newer-wins + tombstone deletes (modelled; sweep TTL not yet wired).
- **Swappable transport** — the sync semantics sit above a transport seam. The
  on-wire backend runs over a reserved `fabric/sync/1` ALPN on fabric's own
  connections and is verified to reach the exact same state as the pure
  reference reconcile.
- **Engine** — the daemon watches each folder (near-instant, not a poll), scans
  changes, reconciles with peers, and materializes results to disk. Manifests are
  persisted per entry so logical versions survive daemon restarts.
- **CLI** — `fabric sync add/ls/rm/reload`. `add` is a convenience writer over
  `syncs.toml` (like `fabric add` → `peers.toml`); `reload` applies the file to a
  running daemon (like `reload-peers`).
- **Control ops** — `SyncReload` and `SyncStatus`.

## [0.1.x] — iroh socket-facade foundation

The shipped foundation before `fabric sync`, released as tags `v0.1.0`–`v0.1.7`.
Reconstructed from git history; not a per-patch breakdown.

### Added
- Local daemon that hides iroh behind local Unix sockets: `expose`
  (`--socket`/`--tcp`/`--exec`) and `dial` with resumable, offset+ACK framed
  tunnels that survive a transport reconnect without reopening the local service.
- Mutual allow-list trust via `peers.toml` (authorized-keys file), enforced at
  the iroh `after_handshake` hook; `add`/`remove`/`peers`/`reload-peers`.
- Built-in ACL-gated `ping` echo and reachability in `status` (direct/relay/mixed
  transport path, round-trip latency); build version in `--version` and `status`.
- Opt-in remote `shell` for trusted peers (`--allow-shell`, off by default).
- Lockout-safe `restart` via a detached helper (safe to run over `fabric shell`).
- `fabric service install` — managed systemd/launchd user service with
  restart-on-failure and a configurable memory backstop.
- Provision-and-go: pre-generate an identity (`key gen`) and deploy a complete
  `peers.toml`; `reload-peers` applies it without an interactive step.
- Release installer (`install.sh`) with prebuilt-binary and `--from-source`
  paths.

### Changed
- Renamed/transferred to the `compoundingtech` GitHub org
  (`github.com/compoundingtech/fabric`; launchd label `com.compoundingtech.fabric`).
- Roaming reliability + Linux server RSS mitigation: in-process iroh endpoint recycle,
  health poller, network-change debounce, bounded server tunnel sessions, and an
  RSS-triggered recycle with a raised (1 GiB) managed-service memory ceiling.
