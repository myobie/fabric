> Status: 0.9 preview of 1.0. The CLI, `--json` output, error codes and the direct exposure wire are being held steady for 1.0 as described in [docs/stability.md](docs/stability.md), but until 1.0.0 that page is a plan, not a promise; on-disk formats and the CLI can still change.

# fabric

fabric is a standalone Rust CLI and local daemon that hides iroh behind local Unix
sockets.

Consumer tools do not link to iroh, know NodeAddr formats, or open QUIC streams.
They ask fabric for a local socket connected to a remote service, then speak their
own protocol over that socket.

## Stability

From 1.0.0, each part of fabric is stable, provisional or internal.
[docs/stability.md](docs/stability.md) lists exactly what is in each level and
the rules every 1.x release follows.

- **Stable**, unchanged in meaning until 2.0:
  - identity and the trust model;
  - `peers.toml` grants;
  - `expose` and `dial`;
  - the direct exposure wire ([docs/tunnel-wire.md](docs/tunnel-wire.md));
  - `fabric://` Git URLs;
  - the commands programs drive, with their `--json` output and error codes
    ([docs/errors.md](docs/errors.md)).
- **Provisional**, which may change in a minor release with a CHANGELOG note:
  - file sync;
  - `fabric-stdio`;
  - `fabric expose --peer-header`;
  - the conveniences around the core: `shell`, `join`, `ca`, `cert`,
    `service`, and `restart`.
- **Internal**, which may change in any release:
  - the daemon-to-daemon framing (`fabric/mux/2`);
  - the control socket;
  - `telemetry.json`;
  - log event names;
  - human-readable output;
  - the update machinery;
  - the Rust crates as libraries.

In a 1.x release, wire and grant semantics do not change; that waits for 2.0.
New commands, flags and `--json` fields arrive in minor releases. Patch
releases only fix bugs.

## Adopt Fabric On Two Machines

Install the same fabric release on both macOS or Linux machines:

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh
fabric --version
```

The installer puts `fabric` in `~/.local/bin` by default. Add that directory to
`PATH` if `fabric --version` is not found.

On each machine, print its stable NodeID:

```sh
fabric id
```

Installing Fabric creates a new local identity but trusts no remote machine.
There is no account, central trust service, or automatic pairing: exchange the
public NodeIDs over a channel you trust, and add each side to the other side's
allow-list. Adding a peer authorizes that NodeID at Fabric's transport boundary;
remote shell and exec remain separate, default-deny target-side capabilities.

Exchange those NodeIDs over a trusted channel. Trust machine B on machine A:

```sh
fabric add <machine-b-node-id> machine-b --allow echo
fabric up
```

`--allow` lists the services this machine lets that peer use. `echo` is the
built-in service that `fabric ping` and the reachability check in `fabric status`
use; a peer with no `echo` grant refuses it, and `fabric status` then lists that
peer as `reachable` with `echo not granted` (it is up; it just cannot be
measured), while `fabric ping` fails. Add other services (`shell`, `exec`, `sync`,
an exposed name) only when you mean to.

`fabric add` is only a convenience writer. Automated or image-based installs
can deploy the complete authorized-keys file instead; see
[Declarative Peer Config](#declarative-peer-config).

Trust machine A on machine B:

```sh
fabric add <machine-a-node-id> machine-a --allow echo
fabric up
```

Trust is deliberately mutual: each daemon accepts connections only from NodeIDs
in its own allow-list, and each side grants the other what it may use. Verify
the connection from either machine:

```sh
fabric status
fabric ping machine-b
```

Run `fabric ping machine-a` on machine B. A successful check prints `pong`, the
round-trip latency, and the active transport path when iroh reports it. `fabric
ping machine-b` works only because machine B granted machine A `echo`. The two
daemons are now connected and ready for `fabric expose`, `fabric dial`, or the
explicitly enabled remote shell.

For a daemon managed by systemd or launchd instead of the background process
started by `fabric up`, run `fabric down` and then:

```sh
fabric service install
fabric service status
```

See [Expose And Dial A Service](#expose-and-dial-a-service) for the next step.

## Join With An Admission Key (the default)

A machine joins by proving it holds an **admission key**. Each machine decides
what holders of a key may do with a `[[trust]]` rule; members are recorded by
node ID and get the key's grants as they stand at each request. The full design
is in [docs/trust.md](docs/trust.md).

On a machine already in the mesh:

```sh
fabric trust key new fleet --allow smalltalk,mcp,echo   # prints a ticket (a secret)
```

On a new machine, either run a command:

```sh
fabric up --key <ticket>                 # hold the key and join the machines it names
fabric trust key import <ticket> --accept --allow smalltalk,mcp,echo   # also accept other holders
```

or write the files, which is all the command does:

```toml
# <config>/keys/fleet.key   (mode 0600)
name = "fleet"
secret = "<hex>"
bootstrap = ["<node id of a machine that accepts the key>"]
```

```toml
# peers.toml
[[trust]]
who = "key:<key id>"
allow = ["smalltalk", "mcp", "echo"]

[[trust]]
who = "node:<node id>"       # an exception for one machine
allow = ["shell", "exec"]
```

Deny always wins (`deny = ["*"]` cuts a node off), grants add up, and removing a
key's rule removes every member it admitted. `fabric trust list | add | rm |
members | prune` and `fabric trust key new | import | ticket | list | rm`
manage both.

## Relays, Proxies And Cloud Sandboxes

`[network]` in `config.toml` (or `fabric up --relay URL --proxy VALUE --ca-root PATH`,
which writes it):

```toml
[network]
relays = ["https://relay.example.com"]   # default: n0's relays
proxy = "env"                            # default: honour HTTPS_PROXY/HTTP_PROXY; or "none", or a URL
extra_ca_roots = ["/etc/ssl/proxy-ca.pem"]   # for a proxy that re-signs TLS
```

iroh ignores proxy variables unless asked; fabric asks by default, so a sandbox
whose only way out is an HTTPS proxy works once the relay's host is allowed.

## Edge: Public HTTP Into The Mesh

`fabric edge` listens on loopback and forwards each route to a service on a
peer, over fabric. Put `cloudflared`, Tailscale Funnel or Caddy in front of it
to make it public; each route's URL carries its own secret:

```sh
fabric edge listen 127.0.0.1:8790
fabric edge add tools --peer silber --service mcp-gateway   # prints /s/<secret>/tools
fabric restart
cloudflared tunnel --url http://127.0.0.1:8790
# https://<host>/s/<secret>/tools/mcp  →  silber's mcp-gateway service at /mcp
```

The peer must grant this machine the service, like any dial. `config.toml`
becomes 0600 once it holds routes, and paths are never logged.

## MCP Servers Across Machines

Expose a stdio MCP server on one machine and use it from another with
`fabric connect`, which joins stdin and stdout to the service:

```sh
# on the machine with the tools
fabric expose smalltalk-mcp --exec -- smalltalk mcp --stdio
# in .mcp.json on the other machine
{ "mcpServers": { "smalltalk": { "command": "fabric", "args": ["connect", "<peer>", "smalltalk-mcp"] } } }
```

An HTTP MCP server needs no bridge: `fabric expose NAME --tcp 127.0.0.1:PORT`
on one side and `fabric dial PEER NAME --tcp 127.0.0.1:PORT` on the other.

## Join An Existing Mesh (add a fresh machine)

Adding a new machine — say a travel laptop — to a mesh that already has peers
(say your desktop and a server) is the same mutual-trust step as above, done once
per existing peer. There is **no auto-pairing/discovery of trust**: you exchange
**NodeIDs by hand**, or let `fabric join` exchange them over an ssh connection
you already have (next section). Trust is symmetric, so the new machine AND each
existing peer must each `fabric add` the other. Nothing is copied between machines except NodeID
strings — they are public keys, safe to paste anywhere. The new machine generates
its own identity on first start; you do **not** copy any file (identity, peers,
config) from an existing machine.

Peers are found by NodeID over iroh discovery (relays), so **no address hints are
needed** and a roaming laptop reconnects on its own as its network changes.
After a local network change the daemon also asks each peer whose connection it
still holds to answer one echo within three seconds and resets only a connection
that does not, at most once a minute per peer; the endpoint itself is not
rebuilt for that.

### Re-key this machine in place

Identity rotation is **prepare → publish over the old identity → activate**.
Fabric never serves two local identities at once.

```sh
fabric identity prepare --json
# {"current":"<old>","next":"<new>"}
```

Preparation durably stores a private 0600 key inside Fabric's home. Repeating it
returns the same `next`; the running daemon is unchanged. Over the still-working
old connection, arrange for every peer to trust `next` with the exact existing
grants and set the old runtime record's immutable expiry (at most ten minutes)
in one [atomic runtime-peer batch](docs/runtime-peer-api.md).
Preparation removes failed scratch-key writes and sweeps abandoned scratch keys
under the identity lock. A malformed pending key can be replaced; other pending
key read failures are errors and leave the key unchanged.
Only after peers have installed that batch:

```sh
fabric identity activate --expect-current <old> --expect-next <new> --json
# {"previous":"<old>","active":"<new>","outcome":"activated"}
fabric identity status --json
# {"current":"<new>","next":null,"state":"active"}
```

Both foreground and background CLI daemons retain the same per-home lifetime
lease through endpoint and child teardown; a stale socket alone is not liveness.

Activation fences exposure changes and stops the old daemon before the single
atomic rename, then asks the existing native supervisor to restart or directly
spawns a standalone replacement daemon. Success waits for the live daemon to
report the new NodeID. If activation fails after requesting shutdown but before
rename, it best-effort restarts the current identity and reports whether recovery
succeeded. The identity remains prepared. Lost-reply retries with the same guards
return `already_active`; they never swap again, and `previous` echoes the caller's
`--expect-current`, not a recovered historical value. A mismatched guard returns
`identity_mismatch` without swapping the identity. The identity lock remains held
through restart: concurrent `status`, `prepare`, or `activate` returns
`identity_busy` rather than waiting.
Interrupt, terminate, and hangup signals cannot interrupt activation's
stop/swap/restart recovery window, including when the invoking SSH session drops.
If teardown has closed the control socket, recovery still waits for its lifetime
lease before restarting the current identity.

After a crash, `status` reports either `prepared` (old key plus pending new key)
or `active` (the rename completed). `restart_failed` is non-zero and includes
`previous` and `active` in the JSON error. Repeat the same activate command to
retry only daemon reconciliation; do not restore the old key. The old daemon
has already stopped before a post-rename restart can fail.

Static and runtime peer policy, exposure declarations, retained transaction and
revocation receipts, and the audit log remain in the same home. Tunnel sessions,
mux connections, queued dials, and persisted dial declarations bound to the old
local NodeID are retired; consumers explicitly establish new dials. Persisted and
ephemeral exposures are carried across this restart without making ephemeral ones
permanent: replacement startup consumes the one-start handoff even if the
activating CLI crashes. An aborted pre-rename activation removes its handoff and
clears a reachable old daemon's exposure fence. If the CLI itself dies after the
snapshot, exposure changes return `identity_busy` until the same guarded
activation is retried or the daemon is restarted. Sync author identity is the
NodeID byte-for-byte: the companion stops its old-author engine and starts a
new-author engine over the existing sync history and files.

The old private key is retained only in a non-serving retired file. Because this
machine cannot observe other machines' expiry records, it uses the conservative
upper bound: ten minutes after activation. The daemon removes expired retired
keys while running; identity commands also perform cleanup, and an offline home
is cleaned on its next daemon start. Retired keys are never loaded for serving.

### Presence, partitions, and local ownership

Fabric reports connection facts about each trusted peer by canonical NodeID.
Any machine can be offline, including a server. Offline is normal; `roaming`
remains descriptive metadata. Once absence is known, a new local dial closes
immediately instead of holding the application until its timeout. Background
connection attempts back off with jitter from seconds through minutes to about
an hour, and reset when a connection, local address change, wake, or relay
reconnection proves that another attempt is useful. A returning daemon connects
to its trusted peers; the same authenticated connection carries traffic both
ways. Healthy sessions survive network notifications without being torn down.

`fabric peer-events --watch` streams newline-delimited JSON from a local,
network-free event journal. Consumers can wake the affected peer immediately on
`online: true`. The journal retains 256 transitions; a daemon restart or stale
cursor produces `reset: true` and a current snapshot. The instance token, cursor,
canonical `peer_id`, observed timestamp, path and cause are included in each
batch. A durable `last_seen` surface remains a consumer responsibility.

The architecture MUST isolate network partitions from unrelated local work:
each machine and its local processes continue from their last instructions
while peers are unreachable, and failure of one remote path MUST NOT cascade
into other local work. Existing sessions, routes, and sync state remain owned by
the runtime that created them. Replicas may resume synchronization after
reconnect, while each consumer remains responsible for safe and atomic
application of received state.

Whether an unavailable peer matters is decided by the active session, route,
sync, or consuming workload—not by a fleet-wide Fabric health classification.
A `fabric shell` resumes the same PTY across a short loss and starts a new
shell in the same terminal when the remote daemon restarted or the loss outlived
the resume window (see the shell notes under [Architecture](#architecture)). After
a wake or a network change the daemon asks each peer it holds a connection to for
one echo and resets only a connection that does not answer. What is still open in
[issue #21](https://github.com/compoundingtech/fabric/issues/21) is a deadline on
the endpoint's own network-change notice and a real laptop sleep/wake run. A future remote
st2 PTY attachment composes with this boundary: Fabric transports the stream,
while st2/PTY owns the PTY child, terminal policy, and lifecycle/expiry.

### One command, if you can already ssh to the other machine

```sh
fabric join server            # an alias from ~/.ssh/config, or user@host
fabric join --all             # every named Host in ~/.ssh/config
fabric join server laptop desk  # several at once
```

`fabric join` uses the ssh you already have, with your own config, agent and
prompts, to run `fabric id` on the far machine, trust that id here under the
host's name, and run `fabric add` plus `fabric reload-peers` there for this
machine. Nothing is copied but two public keys, and what it writes is exactly
what the manual steps below write; `fabric remove` on each side undoes it.

What each side grants is separate, because ssh access is one-directional:

- `--allow shell,exec` (the default) is what the far machine lets **this**
  machine use, which is what an ssh login already amounts to. Add `sync` or an
  exposed name deliberately. The default does not include `echo`, so `fabric
  ping` and `fabric status` cannot reach that machine until you add it:
  `--allow shell,exec,echo`.
- `--grant` is what this machine lets the **far** machine use; the default is
  nothing, because being able to ssh somewhere never let it reach you. The far
  machine's own `fabric ping` and `fabric status` need `--grant echo`.

A join is safe to repeat: without `--allow` or `--grant`, a peer either side
already knows keeps the grants it has. `--name` sets the name the far side
records for this machine (default: this host's short name). `--local-only`
writes trust here and leaves the far side alone. `--dry-run` prints the plan.

`--all` reads the named `Host` entries in `~/.ssh/config` (patterns such as
`Host *` and negations are skipped; `Include` files are not followed). That
file is the list of machines a person has already named for themselves, with
the user, port and key each one needs; `known_hosts` is not used, because it
is a record of every host ever contacted, including services that will never
run fabric, and is often hashed. In `--all` mode, or with more than one host,
ssh runs without prompts, so a host that would ask for a passphrase or a new
host key is reported as not joined rather than stalling the rest. The exit
code is 1 if any host was not joined; the ones that were are trusted on both
sides.

If the far machine has no fabric yet, the join says so and prints the install
command; run it there, then join again.

### 1. On the NEW machine — install, start the managed daemon, print its NodeID

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh
fabric --version
fabric service install                 # launchd/systemd daemon; survives reboot + sleep/wake
fabric id                               # copy this — the NEW machine's NodeID
```

### 2. On the NEW machine — trust each existing peer

Get each existing peer's NodeID by running `fabric id` on it (or ask whoever runs
it). Then, on the new machine:

```sh
fabric add <DESKTOP_NODEID> desktop --allow echo
fabric add <SERVER_NODEID>  server  --allow echo
fabric reload-peers
```

### 3. On EACH existing peer — trust the NEW machine

Using the new machine's NodeID from step 1, run this **on the desktop and on every
other existing peer**:

```sh
fabric add <NEW_NODEID> laptop --allow echo
fabric reload-peers
```

For a peer you can already reach through the mesh (e.g. a server), you can add the
new machine to it **without SSH**, from any machine that already has exec access
to it:

```sh
fabric exec server -- ~/.local/bin/fabric add <NEW_NODEID> laptop --allow echo
fabric exec server -- ~/.local/bin/fabric reload-peers
```

(`fabric exec` requires an `exec` grant for the calling peer in the server's
`peers.toml`. Otherwise, use SSH to run the same two commands.)

### 4. Verify from the new machine

```sh
fabric status                     # each peer should show as reachable
fabric ping server                # prints pong + latency + transport (direct/relay)
fabric exec server -- echo ok     # if that peer enables exec; prints ok, exit 0
```

If `ping`/`status` shows a peer unreachable, the usual causes are one-sided trust
— confirm BOTH the new machine and that peer ran `fabric add` **and**
`fabric reload-peers` — or a missing `echo` grant on the peer being pinged
(`fabric ping` then fails with `is up but has not granted this machine echo`,
and `fabric status` shows the peer as `reachable` with `echo not granted`).
Reachability may start on `relay` and upgrade to `direct`
within a few seconds as iroh hole-punches.

## Build

```sh
cargo build
cargo test
```

The binary is `target/debug/fabric` during development.

Cargo never deletes old build output, so a target directory grows with every
toolchain update, dependency bump and profile. `bin/fabric-sweep-target
TARGET_DIR` removes what no build used within `--days` (default 14) of the
newest build in that directory and keeps the rest, so the next build is not
from scratch. It judges use by the fingerprints cargo reads on every build,
re-arming their access times on each sweep, and keeps each unit's last use in
`.fabric-sweep.json`; a first sweep only records. To shrink a cache to exactly
what the current builds use: `--arm`, run those builds, then `--since-arm`.
`--dry-run` reports first, and `--self-test` checks the tool against throwaway
directories. It is cheap enough to run daily.

## Install

Fast path for macOS and Linux:

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh
```

The remote installer downloads a matching prebuilt release binary into
`~/.local/bin/fabric`, prints the installed version, and fails if that version
does not match the targeted release. Ensure `~/.local/bin` is on PATH. To
install somewhere else, set `FABRIC_BIN_DIR` or `BIN_DIR`.

The remote installer does not silently fall back to source builds. If no
prebuilt binary matches your machine, run an explicit source install:

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh -s -- --from-source
```

**Prebuilt vs. from source.** The plain `curl … | sh` path above downloads a
prebuilt release binary and needs **no toolchain** — the fast path for a fresh
machine. Every *source* path (`--from-source`, a cloned-repo `./install.sh`,
`make install`, `cargo install --path .`, or `cargo build`) instead compiles
fabric locally and therefore requires a **Rust toolchain**; install one first via
[rustup](https://rustup.rs):

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # then: source ~/.cargo/env
```

To pin a release:

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh -s -- --version v0.1.7
```

### On a network GitHub rate limits

The installer finds the latest release from GitHub's `releases/latest`
redirect, and so does `fabric update` since 0.2.13. That redirect is not rate
limited. Older copies of the installer, and `fabric update` up to 0.2.12
(with or without `--tag`), asked `api.github.com` instead. The API allows 60
unauthenticated requests an hour per network address, shared by every machine
behind it. Once a network has spent them, those commands fail with `403
Forbidden`.

An exact version needs no lookup at all. To read the newest tag without the
API:

```sh
curl -sI https://github.com/compoundingtech/fabric/releases/latest | grep -i '^location'
```

Then install that version. The installer downloads only that release's
archive and its `.sha256`:

```sh
curl -sSf https://raw.githubusercontent.com/compoundingtech/fabric/main/install.sh | sh -s -- --version v0.2.20
```

The installer replaces the binaries but not a running daemon. A machine that
already runs fabric as a service should update itself instead, so the update
verifies the restart and keeps a rollback. An installed fabric that asks the
API when it updates can still do this without the API, as long as
`fabric update --help` lists `--url`. Give `fabric update` the archive for its
platform and that archive's published hash, both read from github.com:

```sh
tag=v0.2.20
target=aarch64-apple-darwin   # or x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu
url="https://github.com/compoundingtech/fabric/releases/download/$tag/fabric-$target.tar.gz"
fabric update --url "$url" --sha256 "$(curl -fsSL "$url.sha256" | cut -d ' ' -f 1)" \
  --expect-version 0.2.20+abc1234
```

A hash proves the bytes are the ones you named, not that you named the right
build. So after the download, and before anything installed changes, `--url`
runs the staged binary and refuses it unless it is newer than the installed
one: an older build, the same build or one that cannot be compared stops with
`nothing was installed`, and `--allow-downgrade` is the explicit override. With
`--expect-version` the staged binary must also report exactly that version,
and `--allow-downgrade` never waives that.

From a cloned repo:

```sh
./install.sh
```

or:

```sh
make install
```

The cloned-repo installer builds the current checkout and copies the release
binary to `~/.local/bin/fabric`. It prints the actual installed version; this
path is intentionally for local checkout installs, not remote release installs.

Rust users can also install through Cargo:

```sh
cargo install --path .
```

This installs `fabric` to `~/.cargo/bin`, which rustup normally adds to PATH via
`~/.cargo/env`. Re-run the install command after local changes to update the
installed binary.

For quick development without installing:

```sh
cargo run -- <command>
./target/debug/fabric <command>
```

To install fabric as a user-managed service with OS restart supervision:

```sh
fabric service install
```

On Linux this writes and starts a systemd user unit. On macOS this writes and
starts a per-user LaunchAgent. The service runs the foreground daemon directly as
`fabric --home <home> daemon`; it does not run `fabric up`. No memory ceiling
is set unless you pass `--memory-max-mb`. Fabric declares none by default,
because a healthy working set has not been measured, and a ceiling nobody chose
kills the daemon at a number nobody chose.

On macOS, every command that `fabric exec` runs counts as the daemon's for
privacy permissions (Desktop, Documents, Downloads, Photos, local network).
macOS remembers each permission against the program's code signature, and a
release binary is ad hoc signed, so every update is a new program and the
prompts return. Give the service a code-signing identity to stop that:

```sh
security find-identity -v -p codesigning            # pick one, copy its SHA-1
fabric service install --macos-signing-identity <SHA1>
```

The service then runs a copy of the installed pair inside
`~/Applications/Fabric.app`, signed with that identity under one identifier, and
macOS keeps the permissions across updates. The identity is remembered, so
`fabric update` re-signs each new build the same way; an install that changes
no bytes leaves the app untouched. The installed binaries stay where they were
and the updater still replaces and rolls back those. If signing fails, the
service runs the installed binary directly and says so.
`--no-macos-signing-identity` goes back to that and removes the app.
The first start of the signed app asks for each permission one last time.

If you set a ceiling, leave headroom above the measured healthy working set.
Fabric never recycles an endpoint because of RSS. On glibc Linux, each new
128 MiB RSS growth step asks the allocator to return pages it already considers
free. This request cannot free live allocations or enforce a memory limit.

### A host that runs code you do not trust

A CI runner executes code from pull requests, so treat it as hostile. Give it
no way to reach the machines you work on:

```sh
fabric add <ci-nodeid> ci --dial-only
```

`dial-only` means this machine may dial the peer (`fabric exec ci -- ...` works
if the peer grants it) and the peer may never use anything here. It is not let
in as an inbound connection, no service, exposure, sync, Git or file transfer
reaches it, and a stream it opens back on the connection this machine
dialled is answered with an immediate refusal that uses none of the daemon's
shared slots. It overrides `allow`: whatever that list says, even a hand edit that lists `shell` and `exec` beside the flag, the peer is granted
nothing, and `fabric doctor` reports the contradiction. `fabric add --allow`,
`fabric join --grant` and `fabric git grant` for a dial-only peer are refused.
To undo it, run `fabric remove ci`. An empty `allow` list is not the same
thing: nothing stops a later edit from filling it, and the host is still let in
as a connection.

The other direction is the CI host's own `peers.toml`: list each machine that
drives it with the services it should accept, and nothing else. A machine that
never needs to dial the CI host should not list it at all, which is stricter
still: the host is then refused at the handshake like any stranger.

### A peer that only dials in

A phone or a laptop behind a firewall connects to you and is never somewhere
you can connect to. Without help, fabric probes such a peer every few seconds
and reports it offline whenever it is not connected:

```sh
fabric add <phone-nodeid> phone --inbound-only --allow echo,web
```

`inbound-only` means the peer is served under its `--allow` list when it
connects, exactly like any other peer, and this machine never dials, probes or
announces to it. The liveness loop, the network-change checks, the start-up
announcement and `fabric status` all leave it alone; `status` and `doctor`
show it as `inbound-only` and connected or not connected, never as offline.
`fabric ping`, `exec`, `shell`, `dial` and sync for that peer are refused with
a message that says why, and a sync entry for `peers = "*"` skips it. Its
build is not checked, because that needs an exec to the peer.

It is the opposite direction from `--dial-only`, and the two cannot be combined
(`fabric add` refuses the second flag). A later `fabric add` or `fabric join`
keeps the flag; to undo it, run `fabric remove phone` and add the peer again.

### Enabling remote shell and exec

Both remote shell (`fabric shell <peer>`) and non-interactive remote exec
(`fabric exec <peer> -- <cmd>`) are **default-deny**. Each peer needs an
`allow` array that contains `shell` or `exec`. A peer with no `allow` field has
no grants.

Set the policy on each peer entry in `peers.toml`:

```toml
[[peers]]
id = "<peer-node-id>"
name = "desktop"
allow = ["echo", "shell", "exec"]
```

Reload the file after each policy change:

```sh
fabric reload-peers
```

The daemon applies each peer array during `reload-peers`. Format 2 readers
ignore the old global keys. The old command flags remain accepted for
compatibility, but they do not decide policy.

If `fabric shell <peer>` or `fabric exec <peer> -- …` fails with
`unknown peer <peer>`, the problem is on the **calling** side, not the target: the
caller has no trusted peer under that name. Names are per-machine — each machine
can call the same NodeID whatever it likes — so a peer that resolves on one box
may be missing, or named differently, on another. Fix it on the caller:
`fabric add <nodeid> <peer>` then `fabric reload-peers`
(see [Join An Existing Mesh](#join-an-existing-mesh-add-a-fresh-machine)). This is
independent of whether the target serves shell/exec.

`fabric shell` gives a **real interactive TTY** (it allocates a PTY on the remote,
like `ssh -t`), so job control, `stty`, and full-screen programs work.
`fabric exec` is non-interactive — it runs the command with piped stdio and **no
TTY**, so `fabric exec <peer> -- bash -i` reports "no job control" / "stdin isn't a
terminal". That is expected: use `fabric shell` when you want an interactive shell.

`fabric exec` returns when the remote command exits, with that command's exit
code. A process the command leaves running in the background keeps running, but
it does not keep `fabric exec` alive: the exit frame follows the command's last
output after a 200 ms grace, and anything the background process writes to the
inherited pipes after that is not forwarded. Redirect its output on the remote
side if you need it.

**Gotcha — the remote shell runs in the daemon's session, not your login
session.** `fabric shell` spawns the shell as a child of the remote fabric daemon.
On a managed install that daemon runs under launchd/systemd — a **non-GUI** session
with no Keychain/`login` context. A shell-startup (`.bashrc`/`.zshrc`/prompt) that
depends on the GUI login session — e.g. macOS `security show-keychain-info` on the
login keychain, `ssh-add`, or anything that blocks waiting for a GUI unlock prompt
— can **hang** the interactive shell (the connection is fine; the dotfiles are
stuck). To make this easy to guard, fabric sets **marker env vars** in the remote
session: `FABRIC_SHELL=1` inside a `fabric shell`, `FABRIC_EXEC=1` under
`fabric exec`, and `FABRIC_PEER=<nodeid>` (the connecting peer — who opened the
session) in both. Gate fragile startup on them rather than running it
unconditionally, e.g. near the top of your `.bashrc`/`.zshrc`:

```sh
# Skip GUI/login-session-dependent startup when invoked over fabric.
if [ -n "$FABRIC_SHELL" ]; then
  # keychain unlock, ssh-add, slow xcode/brew probes, etc. — skip or make non-blocking
  return 2>/dev/null || true
fi
```

The service uses the same fabric home, identity, persisted exposes, and trusted
peer allow-list. It does not install SSH keys or change fabric's authorization
model.

Migrating an already-installed service across a launchd or systemd identity
change restarts the daemon. Do not perform that switchover through the daemon's
own `fabric shell`: it severs the only recovery path if the replacement fails.
Build and verify the replacement first, keep a rollback binary, and schedule the
swap for a window with independent machine access.

## Upgrading Fabric Safely

Upgrading the fabric binary under a running daemon — especially on a remote
machine reached only over `fabric shell` — must be done lockout-safe: a botched
restart can sever the only path back to the box. Follow this order.

Download a release asset directly, verify it against that asset's published
`.sha256`, and stage both the old and new binaries with same-directory
renames. A release archive contains exactly two members named literal `fabric`
and `fabric-sync` (not dot-prefixed paths). Verify that shape before extracting:

The updater accepts two archive shapes and rejects every other member set: the
pair, `fabric` and `fabric-sync`, and a single `fabric` member. A one-member
install removes an installed companion and keeps both prior binaries for
rollback.

Releases publish the pair at `fabric-<target>.tar.gz`. Release `0.2.4` also
published `fabric-only-<target>.tar.gz` for a strict one-member reader, which an
installed build could take only through `fabric update --url ... --sha256 ...`.

`fabric update` arms a detached verifier before it replaces either binary. On
macOS, launchd owns a transient one-shot job across terminal loss and system
sleep. The job removes itself after a successful restart or a rollback.

An update that `fabric exec` or `fabric shell` started on a Mac runs inside the
daemon it restarts, so it hands the restart to a process in a session of its
own (log: `logs/update-restart.log` in the fabric home) and returns; the
verifier above still confirms the new version or rolls back. A release whose
bytes equal the installed pair installs nothing and restarts nothing.

```sh
set -eu

tag='v0.2.40'   # the release to install
case "$(uname -s):$(uname -m)" in
  Darwin:arm64) target='aarch64-apple-darwin' ;;
  Linux:x86_64) target='x86_64-unknown-linux-gnu' ;;
  Linux:aarch64|Linux:arm64) target='aarch64-unknown-linux-gnu' ;;
  *) echo "unsupported release target: $(uname -s):$(uname -m)" >&2; exit 1 ;;
esac

asset="fabric-$target.tar.gz"
release_url="https://github.com/compoundingtech/fabric/releases/download/$tag"
download_dir="$(mktemp -d)"
trap 'rm -rf "$download_dir"' EXIT

curl --fail --location "$release_url/$asset" --output "$download_dir/$asset"
curl --fail --location "$release_url/$asset.sha256" --output "$download_dir/$asset.sha256"

# The release publishes ONE .sha256 per asset, not a combined manifest. The file
# holds "<hash>  dist/<archive>", with the builder's path still in it, so
# `shasum -c` fails here. Take field one and compare it ourselves.
expected="$(awk 'NR == 1 { print $1 }' "$download_dir/$asset.sha256")"
test -n "$expected"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$download_dir/$asset" | awk '{ print $1 }')"
else
  actual="$(shasum -a 256 "$download_dir/$asset" | awk '{ print $1 }')"
fi
test "$actual" = "$expected"

members="$(tar -tzf "$download_dir/$asset")"
if [ "$members" != "$(printf 'fabric\nfabric-sync')" ]; then
  printf 'unexpected release archive members:\n%s\n' "$members" >&2
  exit 1
fi
tar -xzf "$download_dir/$asset" -C "$download_dir"
# A binary reports `<version>+<short commit>`; older tags carried the commit too.
version_ok() { case "$1" in "${tag#v}"|"${tag#v}"+*) return 0 ;; *) return 1 ;; esac; }
version_ok "$("$download_dir/fabric" --version)"
version_ok "$("$download_dir/fabric-sync" --version)"

# Confirm this is the exact path in launchd/systemd ExecStart before replacing it.
fabric_path="${FABRIC_BIN_PATH:-$(command -v fabric)}"
test -x "$fabric_path"
sync_path="$(dirname "$fabric_path")/fabric-sync"
rollback="$fabric_path.rollback-$(date -u +%Y%m%dT%H%M%SZ)"
sync_rollback="$sync_path.rollback-${rollback##*.rollback-}"
install -m 755 "$fabric_path" "$rollback.new.$$"
mv -f "$rollback.new.$$" "$rollback"
if [ -e "$sync_path" ]; then
  install -m 755 "$sync_path" "$sync_rollback.new.$$"
  mv -f "$sync_rollback.new.$$" "$sync_rollback"
fi
install -m 755 "$download_dir/fabric" "$fabric_path.new.$$"
install -m 755 "$download_dir/fabric-sync" "$sync_path.new.$$"
mv -f "$fabric_path.new.$$" "$fabric_path"
mv -f "$sync_path.new.$$" "$sync_path"
test "$("$fabric_path" --version)" = "$("$sync_path" --version)"
echo "installed $("$fabric_path" --version); rollback pair: $rollback"
```

Set `tag` to the release being installed. `FABRIC_BIN_PATH` is only needed when
the service's `ExecStart` binary is not the `fabric` found on the interactive
shell's `PATH`. Do not compile a release through `fabric exec` on a managed
target: the compiler inherits the daemon's service cgroup and, if a memory
ceiling is set, can exhaust it and restart the daemon that provides the
connection.

1. **Install the new binary atomically, at the path the daemon runs from.**
   `install.sh` installs via a temp file plus a rename, so it can replace the
   binary while the daemon is running: the daemon keeps executing the old inode
   while the path points at the new one. Never `cp` over a running binary in
   place (Linux fails with `ETXTBSY`, "text file busy"). Confirm the daemon's
   binary path first (from its service unit or `ps`) and install there. Keep the
   previous binary as a rollback before installing, e.g.
   `cp ~/.local/bin/fabric ~/.local/bin/fabric.rollback`.

2. **Restart through the daemon's supervisor** so the restart survives your
   shell disconnecting. The command depends on how the daemon is supervised:
   - **systemd user service** (`fabric service install`, or a custom unit such
     as a keepalive unit): `systemctl --user restart <unit>`. systemd re-execs
     the new binary at the unit's `ExecStart` path.
   - **launchd (macOS LaunchAgent)**: `launchctl kickstart -k gui/$UID/<label>`.
     launchd re-execs the new binary at the plist's program path.
   - **Plain `fabric up` background daemon** (no OS supervisor): `fabric restart`.
     A detached helper stops the old daemon and starts a fresh one and survives
     the invoking shell disconnecting.

   `fabric restart` refuses under systemd or launchd supervision: a clean exit
   could otherwise leave the supervised job stopped while an unmanaged daemon
   runs.
   And **never** run a naked `fabric down` then `fabric up` over a remote shell —
   if the shell drops in between, the daemon is down with no supervisor and you
   are locked out.

3. **Verify from a fresh shell** (not the one that drove the restart):
   `fabric --version` matches the new release, `fabric status` shows trusted
   peers still reachable, and `fabric sync ls` if sync is configured. If anything
   is wrong, restore the rollback binary and restart again.

For a coordinated multi-machine upgrade, stage the new binary on every machine
first (install, then hold the restart), then restart them in one planned window
to keep the transport blip to a single interval.

## State

By default fabric stores local runtime state in:

```text
~/.local/share/fabric
```

Use `--home <dir>` or `FABRIC_HOME=<dir>` to run multiple local nodes on one
machine.

The identity file contains the persisted iroh secret key. The public key is the
node's stable NodeID.

Trusted peers are declarative config. With the default home, fabric reads and
writes:

```text
~/.config/fabric/peers.toml
```

If `--home <dir>` or `FABRIC_HOME=<dir>` points at a **non-default** directory,
fabric reads and writes `<dir>/peers.toml` instead — an isolated node with its
own allow-list. As a deliberate exception, an explicit `--home`/`FABRIC_HOME`
equal to the **default** state root (`~/.local/share/fabric`) still uses
`~/.config/fabric/peers.toml`, so the managed service — which always launches the
daemon as `--home <default-root>` — and the interactive CLI never disagree about
where peers live. The daemon loads this authoritative allow-list on startup and
when `fabric reload-peers` is run.

Older default-home installs may have peer entries in
`~/.local/share/fabric/config.toml` or `~/.local/share/fabric/peers.toml`.
Fabric migrates those entries to `~/.config/fabric/peers.toml`; an existing
canonical `peers.toml` wins.

Connection counters live in `<home>/telemetry.json`. They are lifetime history,
not current connection state. An unreadable file starts the counts over and says
so rather than stopping the daemon. Delete the file to reset the counts.

### Did my session actually come back?

`fabric status` answers this from counters that survive a daemon restart:

```text
current connections
  server	id=19 age=12.5s attach_failures=0 last_failure=none last_application_progress=450ms ago
session history (lifetime totals)	since 2026-08-24T14:12:09Z
  server	lifetime_lost=4 lifetime_resumed=4 lifetime_failed=0 lifetime_attempts=7 reconnect_p50=2.0s reconnect_max=4.5s
    lost_on=direct=3,relay=1 resumed_on=direct=2,relay=2
  laptop [not in peers.toml]	lifetime_lost=3 lifetime_resumed=0 lifetime_failed=1 lifetime_attempts=10885 reconnect_p50=- reconnect_max=-
```

The current block resets when Fabric replaces that exact shared connection.
Three consecutive tunnel attach failures cause that replacement. Only sustained
application progress clears the failure count. Admission and a short attach do
not clear it.

The history heading gives the start of the cumulative counter window. A daemon
restart does not reset it. A reset caused by an unreadable or incompatible
snapshot says why on the same line. A snapshot from before window tracking says
that its start is unknown instead of inventing a time.

Read the pair, not either number alone: 4 resumed out of 4 lost and 4 out of 40
are very different systems. `lifetime_attempts` counts every retry, so it exceeds
`lifetime_lost`
whenever a break needed more than one try. `reconnect_p50` is the measured time
from the loss to the resume, which is not the retry backoff delay the log line
reports. The percentiles come from bounded histogram buckets, so they are
approximate and never exceed the largest sample seen; `reconnect_max` is exact.

The path breakdown answers "came back how". A session lost on `direct` that
resumes on `relay` is fabric falling back correctly. If that becomes the normal
outcome for a peer, the direct path to it is unhealthy even though the peer
still reports reachable.

A peer with no recorded loss is omitted. A separate `no losses recorded` line
means nothing has dropped during the displayed window. A telemetry peer that is
absent from the current allow-list is marked `[not in peers.toml]`. Its totals
are history, not evidence that Fabric still dials the removed peer.

### Which path is this peer actually using?

The peer table above shows one instantaneous ping. `fabric status` also reports
what every probe during the displayed telemetry window measured, split by path:

```text
paths
  laptop	reachable 252/252
    relay 	78%	n=196	mean=83.0ms	max=316.0ms
    direct	22%	n=56	mean=84.7ms	max=680.8ms
  server	reachable 252/252
    direct	99%	n=250	mean=64.8ms	max=335.3ms
    relay 	1%	n=2	mean=74.6ms	max=76.6ms
```

The busiest path is listed first, because which path a peer spends its time on
is usually the finding. Compare the two rows for one peer, not one peer against
another.

Read the example: `server` holds a direct path 99% of the time at 64.8ms — a
stable address. `laptop` sits on the **relay** 78% of the time, and when it does
get a direct path that path is no better on average and far worse at the tail,
680.8ms against 316.0ms. That is what a peer behind a moving address looks like.

Unlike the reconnect percentiles above, these are **exact**: `mean` and `max`
are stored precisely rather than bucketed. Percentiles are deliberately not
reported here — the latency buckets double in width, so around 50–200ms two
genuinely different paths fall into the same bucket and print identical
percentiles, hiding the difference this table exists to show.

Fabric also uses this evidence conservatively. Three consecutive samples must
exceed both one second and eight times that transport class's baseline before
Fabric closes the shared peer connection. The next stream creates a fresh
multipath connection, so iroh can select direct or relay again. A 60-second
per-peer cooldown prevents a redial storm. An endpoint generation change clears
the old evidence.

Git, sync, shell, exec, send-file, echo, and exposed services share this one
connection as separate streams. Simultaneous cross-dials converge on one
connection. Recent application traffic proves liveness, so Fabric skips the
next redundant health probe for that peer.

A peer is listed on probe evidence alone, so a healthy peer that has never
dropped a session still shows its paths.

Daemon diagnostics use dedicated writer threads. Validation output has a queue
of 4,096 records plus one being written, bounded to 4 MiB including that record;
stderr has 1,024 queued records plus one, bounded to 1 MiB. Producers drop a
record when either bound is full, when it exceeds the byte bound, or when a
write fails. The writer reports the accumulated dropped-record count when the
sink recovers. CLI output remains synchronous.

Connection telemetry replaces one pending snapshot with the latest counters;
serialization, writing and atomic rename run on a separate thread, outside the
in-memory counters mutex. Failed writes retry the latest snapshot. Shutdown
allows up to one second for telemetry and another half-second for diagnostics;
a stalled disk does not extend these waits. Abrupt exit can lose queued log
records, pending loss summaries and telemetry updates that have not reached
disk. These files provide best-effort diagnostics rather than durable auditing.

### Exec and shell audit history

`fabric audit [--since 1h] [--peer laptop] [--limit 10000] [--json]` reads local audit events,
including when the daemon is stopped. It records authenticated callers, local
labels, exec argv, process outcomes and payload counts. It records shell start
and end, without keystrokes or output content. `status --json` and `audit --json`
show the running audit loss counter; an unavailable counter is null. Audit
writes fail open through their own bounded writer queue. Argv snapshots are
capped at 64 KiB encoded with explicit truncation metadata. The reader defaults
to the newest 10,000 matching records, also bounded to 16 MiB, and reports
omitted history. Pre-auth exec/shell refusals are coalesced with suppression
counts so unrelated or rotating-key traffic cannot fill the call queue.

See [audit storage, retention and detection gaps](docs/audit.md). The file is
0600, rotates at 10 MiB or 24 hours, and retains up to ten rotated segments,
with segments older than 30 days pruned when the writer opens or rotates.

### Fabric deletes its own old logs

The daemon writes one validation log per day to `<home>/logs/` and **keeps the
most recent 45, deleting older ones**. Say this out loud rather than let someone
find it out: a log from more than 45 days ago is gone, and an empty directory is
a bad way to learn that.

Forty-five days is chosen from the job the logs do, not rounded for looks. It has
to outlast a month away from the machine, so a fault in the first week is still
readable on return, with margin for the gap before anyone looks. At the observed
rate of 8.8–10.3 MB per day that is roughly 420 MB.

`FABRIC_LOG_RETENTION_DAYS` overrides the count. **`0` disables deletion
entirely** and restores unbounded growth, which is the right trade only if you
would rather spend disk than lose history. An unparseable value falls back to the
default rather than to unbounded, because failing open on an unattended machine
is the worst outcome. The daemon records the value it resolved in the
`diagnostic_logging_init` line, so the running config is checkable.

This bounds the **number of files**, which is what stops indefinite growth. It
does not bound bytes: one noisy day has reached 587 MB, so a bad run still costs
far more than the daily average suggests. Capping that is a question about log
volume, not retention.

Fabric does not reclaim logs written before this bound existed. Deleting those is
an operator's call.

## Developing Fabric (dev vs prod)

A production fabric daemon is often load-bearing (it may be your only path to a
remote machine), so **hack on fabric without touching the prod daemon** by
running a **dev instance on its own home**. Because a home owns its control
socket, identity/NodeID, config, and (ephemerally) its UDP port, a dev instance
on a distinct home is structurally unable to collide with prod.

Set `FABRIC_HOME` once for your dev shell and every `fabric` command targets the
dev instance — nothing to forget:

```sh
export FABRIC_HOME=~/.local/share/fabric-dev   # or a repo-local ./.fabric-dev
fabric up                                       # a manual dev daemon on its own home
fabric status                                   # talks to the dev daemon, not prod
fabric down                                     # stops only the dev daemon
```

Rules that keep dev and prod from fighting:

- **Prod is the only OS-managed service.** `fabric service install` **refuses a
  non-default home** — a second managed service would share the one global
  service label and fight the prod daemon. Dev instances run manually via
  `fabric up`, never as an installed service.
- **Mutating commands warn on a home mismatch.** If `fabric down`/`restart`
  can't reach a daemon at the target home but one *is* running on the default
  home, fabric warns you (you probably forgot `--home`/`FABRIC_HOME`, or your dev
  daemon is down).
- **The default home is prod.** A bare `fabric …` with no `--home`/`FABRIC_HOME`
  targets `~/.local/share/fabric` — that's the prod daemon. Keep `FABRIC_HOME`
  set while developing.

The same pattern applies to any per-instance daemon: per-instance
home/socket/identity, prod is the one service, dev is a manual run on a distinct
home.

Three branches on `origin` are neither merged into `main` nor known to be
obsolete, so `git branch --merged` will never retire them. Before you tidy them
away, read [docs/unresolved-branches.md](docs/unresolved-branches.md) — it says
what is known, what is not, and why deleting them on a guess is the wrong trade.

## Commands

```sh
fabric --version
```

Print the installed build version as `<semver>+<short-git-sha>`.

```sh
fabric key gen --out <path>
```

Generate an identity file without a running daemon and print its public NodeID.
The output file is in the same format as `<home>/identity.toml`, so it can be
pre-installed onto another machine before that machine ever starts fabric.

```sh
fabric id
```

Print this node's stable NodeID, generating and persisting it on first use.

```sh
fabric peers
```

Read and list the entries in the authoritative `peers.toml`, one per line:
NodeID, name, and the services granted (`no services`, or `dial-only` for a peer
marked that way). With `--json`, one object, `{"peers": [...]}`.

Every command accepts `--json`. Where it has a result to print, it prints one
JSON object on stdout and nothing else; on a failure it prints one error object
and exits with the code's status. [docs/json-output.md](docs/json-output.md)
lists the commands and their exact shapes, and [docs/errors.md](docs/errors.md)
the error codes. A command not listed there prints what it always did.

```sh
fabric git install-helper
fabric git share <remote> <repository>
fabric git grant <remote> <peer> --read|--write|--read-write
fabric git revoke <remote> <peer> --read|--write|--all
fabric git unshare <remote>
fabric git ls
fabric git status

git clone fabric://<peer>/<remote>
git remote add <name> fabric://<peer>/<remote>
```

Store a local Git directory and its exact peer grants in `peers.toml`. A share
starts with no access. Read and write are separate grants. A read grant serves
`git upload-pack`. A write grant serves `git receive-pack`, can update every ref
that Git accepts, and can run the repository's receive hooks.

Git finds `git-remote-fabric` on `PATH` for each `fabric://` URL. The installer
and updater place that relative helper link beside the `fabric` binary. Run
`fabric git install-helper` to repair a missing link. The command refuses to
replace an unrelated file.

The URL contains only a peer name and a declared remote name. It never contains
a host filesystem path. Fabric authenticates the peer, reads the requested
remote and operation, and checks the exact `git/<remote>/read` or
`git/<remote>/write` grant before it starts a Git process. Fabric runs Git with
direct arguments and no shell.

```sh
fabric reload-peers
```

Validate `peers.toml` and apply it to the running daemon without restarting.

A reload that succeeds also ends what the new file no longer allows. A peer
that lost a service loses its open sessions for that service, attached or
detached, and a peer that is no longer listed loses every session it had open
here. Its other services, and the sessions this machine opened to other
peers, carry on. A Git request that is already running finishes; the next one
is checked against the new grants.

A reload that fails ends nothing. If the file cannot be read or parsed, the
daemon refuses every new connection until a reload succeeds. If it parses but
fails validation, the previously loaded allow-list stays in force.

```sh
fabric status
```

Show the running daemon's local state and check every trusted peer. An absent
peer is offline regardless of its machine kind. Reachable peers include latency
and the `direct`, `relay`, or `mixed` transport path when iroh supplies it.
Status also prints the daemon build.

The check is an echo ping. A peer that trusts this machine but has not granted it
`echo` refuses the ping, and is listed as `reachable` with `echo not granted`
(`"echo_denied": true` in `--json`) rather than offline, since the refusal is the
peer answering; it has no latency or path to show, and `fabric ping` on it says
the peer is up but has not granted `echo` (exit 77). A peer that does not trust
this machine at all is still listed as offline.

The status latency and transport describe only that echo sample. With
`echo_denied`, their null values are not evidence for a different service's
availability or route. Keep the exact grants you need and run
`fabric probe PEER SERVICE --json` to measure the permitted protocol; its
`protocol` field names what was tested. A successful probe is a sample of that
protocol at that instant, not proof of the path of every workload session.

```sh
fabric add <nodeid> [name] [--addr-json JSON] [--allow service,...]
```

Trust a peer NodeID and optionally assign a human name. `--addr-json` is an
optional local/direct address hint for deterministic same-machine testing; normal
key-only dialing relies on iroh address lookup.
An omitted `--allow` grants no service. A peer that grants nothing cannot be
pinged: `fabric status` shows it as `reachable` with `echo not granted`. Grant it
`echo` to measure it.

```sh
fabric remove <nodeid-or-name>
```

Remove a trusted peer. A running daemon applies it at once and ends the
sessions that peer had open here.

```sh
fabric up [--foreground]
```

Start the local fabric daemon. Without `--foreground`, this spawns a background
daemon and logs to `<home>/logs/daemon.log`. After the daemon is ready, `fabric
up` runs the same echo-ping reachability check used by `fabric status` and
prints one line per trusted peer.

The hidden shell and exec flags remain accepted for compatibility. They do not
change policy.

```sh
fabric down
```

Stop the local daemon and wait for its lease to be released, including endpoint
and exec-child cleanup. An immediate `fabric down && fabric up` can then start
without racing the old process. The wait is bounded at 15 seconds; if the lease
is still held, `down` reports `fabric:daemon_stop_timeout` (fault, exit 69) and
says the daemon is still stopping.

```sh
fabric restart
```

Schedule a lockout-safe daemon restart through a detached helper and return
before the running daemon goes down. This is safe to run over `fabric shell`: the
helper writes progress to `<home>/logs/restart.log`, stops the old daemon, and
starts a fresh one even if the invoking shell connection drops.

This command is only for an unsupervised daemon started by `fabric up`. It
refuses when the selected default home has an installed launchd or systemd
service, before it schedules the helper. The refusal names the native restart
command so the service manager stays responsible for the replacement process.
If ownership cannot be read, it also names the native status command to run.

The hidden shell options remain accepted for compatibility. They do not change
the policy in `peers.toml`.

```sh
fabric addr
```

Print the running daemon's current iroh `EndpointAddr` as JSON. This is mostly a
local-test aid for `--addr-json`; it is not part of the consumer contract.

```sh
fabric expose <protocol> --socket <local-unix-sock>
fabric expose <protocol> --tcp <host:port>
fabric expose <protocol> --exec [--max-children N] -- <cmd> [args...]
fabric expose <protocol> --ephemeral ...
```

Expose a local service to trusted peers under the protocol's ALPN. `--socket`
connects each fabric tunnel session to an existing Unix socket service. `--tcp`
connects each tunnel session to an existing local TCP service. `--exec` spawns
the configured command with piped stdin/stdout for each fabric tunnel session;
pass the command as argv after `--`, not as a shell string. Child stderr is
written to the fabric daemon log with the tunnel session id. Exec exposures
default to at most 32 active children per exposure; use `--max-children` to set
a different per-exposure cap.

Through a generic dial listener, an exposure's child-limit refusal now waits
up to the dial's queue timeout (default 10 seconds) before the local client sees
EOF; it cannot start an extra child. Set `fabric dial --queue-timeout 0` to
restore immediate refusal. Zero disables local capacity waiting and remote
capacity retries, while ordinary connections with available capacity work.

Exposes are persisted by default to `<home>/config.toml` and are restored when
the daemon starts. `fabric add` writes the separate authoritative `peers.toml`,
which holds every peer's grants. Use `--ephemeral` for short-lived test exposes
that should not survive a daemon restart.

Only permitted remote NodeIDs are accepted before the local socket is opened or
the local TCP connection or exec command starts. If no trusted peer can reach a
new exposure, `fabric expose` warns once and names the peers that need the new
service in their `allow` lists.

```sh
fabric unexpose <protocol>
```

Stop accepting a protocol and remove its persisted config entry.

```sh
fabric dial <peer> <protocol>
fabric dial <peer> <protocol> --tcp <local-host:port>
fabric dial <peer> <protocol> --tcp <local-host:port> --queue-timeout 10
```

Create and print a local Unix socket path. Connections to that socket are
tunneled to the peer's exposed protocol over iroh. With `--tcp`, fabric listens
on the local TCP address and forwards each accepted connection to the peer's
exposed protocol. Generic Unix and TCP dial declarations persist in
`config.toml`, keyed by canonical peer ID, and restore on daemon startup. A TCP
bind with port zero persists the port actually allocated. An offline peer does
not remove its listener. Remove all listeners for that peer and protocol with
`fabric undial <peer> <protocol>`. Per-command shell and exec sockets stay
transient.

Each connection through a generic Unix or TCP dial listener uses one resumable
tunnel session. The daemon **exposing** the service limits sessions to 16 per
peer and 64 across all peers by default. These are shared across protocols, not
separate limits for each listener. Set them in that daemon's `<home>/config.toml`:

```toml
[server_sessions]
max_per_peer = 16
max_total = 64
detached_ttl_secs = 900
```

Restart the exposing daemon after changing these settings. All values must be
positive, and `max_per_peer` must not exceed `max_total`. Startup flags
`--server-session-max-per-peer`, `--server-session-max-total`, and
`--server-session-detached-ttl-secs` override the corresponding config values
for that daemon invocation. Changing the dialing daemon's server limits does
not change the remote service's cap.

The limits bound memory and retained service connections: a session can buffer
up to 4 MiB of outgoing unacknowledged data, plus transport and service memory.
Detached sessions can be evicted to admit new ones before their 900-second
retention period ends; evicted sessions cannot resume. Raising the caps allows
more live sessions but increases the possible memory use.

Generic dial listeners share a queue per peer, across Unix/TCP listeners and
protocols. Each dialing daemon allows 16 active sessions per peer and bounds
outstanding connections to 144 (16 active plus 128 waiting). New connections
wait for local capacity; a remote session-cap refusal before admission is
retried within the same 10-second deadline. Set `--queue-timeout` in seconds
(0 for immediate refusal, otherwise at least 0.001); it is saved with the dial and restored on daemon startup.
Repeating a dial updates the listener's timeout for new connections. Waiting
connections keep their original deadline. A full queue or an expired deadline
reports `fabric:session_limit_reached` in the dialing daemon's log; the local
client's socket closes. Other remote refusals fail immediately, and requests already
admitted are never retried as new sessions. Different dialing daemons have
separate queues; contention at the exposing daemon's total cap still waits
within each caller's deadline. Applications can reuse connections or retry a
refusal after that deadline.
Built-in exec and shell calls use this same local peer and daemon budget,
with a fixed 10-second capacity wait. Each call keeps its own one-shot socket;
accepting it removes the rendezvous path while the accepted connection waits.
Exec reports an expired or full queue in its framed error response; shell
closes the connection, and both log `fabric:session_limit_reached`. This local
wait does not add remote admission retries to built-in services. The
`--queue-timeout` setting applies to generic dial listeners.
See [the session-limit failure mode](docs/failure-modes.md#session-limits).

```sh
fabric peer-events [--watch] [--instance TOKEN] [--after CURSOR]
```

Read cached peer transitions, optionally waiting for changes. A watch waits up
to 30 seconds per batch by default (`--timeout-ms`, capped at 60 seconds). Idle
batches contain no events. Retain `instance` and `cursor` for the next request;
when `reset` is true, replace the consumer's cached presence with the snapshot.
`cause` describes observed `connected`, `connection_closed` or `unreachable`
facts; it does not guess why a remote machine returned. `path` is the observed
`direct`, `relay`, or `mixed` path when available. `fabric addr` is unchanged.

```sh
fabric exec <peer> -- <cmd> [args...]
```

Run a command on a trusted peer without a terminal: its stdout and stderr come
back on this side's stdout and stderr, and `fabric exec` exits with the remote
command's exit status. The peer must grant this machine `exec`; a refusal exits
126 with a message that names the peer and the service. See
[Enabling remote shell and exec](#enabling-remote-shell-and-exec).

```sh
fabric probe <peer> <protocol> [--timeout SECONDS]
```

Ask, with one connect and no state, whether a peer serves one protocol right
now. The exit status is the answer: 0 supported, 1 unsupported, 2 unreachable, 3
timed out. A local failure (no daemon, an unknown peer) is not one of those
answers: it exits 64 with an error, so a broken question is never read as "the
peer does not serve it". With `--json` it prints
`{"peer", "peer_id", "protocol", "outcome", "round_trip_micros", "transport",
"error", "code", "class"}`.

```sh
fabric send-file <peer> <path> [--as <name>]
```

Send one file to a peer. It lands in `<home>/inbox/<your NodeID>/<name>` on the
receiving machine, and the sender cannot choose a different place: `--as` takes a
relative name only. One shot, one direction, nothing is ever deleted, files up to
2 GiB. The peer must grant this machine `send-file`.

```sh
fabric doctor
```

Say what is wrong with this machine, in words a stranger can act on. Each check
reads `ok`, `info`, `setup`, `problem` or `unknown`; an `unknown` means a check
could not answer, and counts as needing attention. The exit status is the answer:
0 nothing needs attention, 1 a problem or a setup step, 2 a usage error, 3
unknown. It changes nothing. A peer that refuses `exec` by policy shows its build
as `info`, not `unknown`, and does not change the exit status.

```sh
fabric update [--check | --dry-run | --rollback] [--tag TAG | --url URL --sha256 HASH]
```

Replace this machine's fabric with a verified build and restart it. It refuses a
build that is not newer unless `--allow-downgrade` is given, and for `--url` it
runs the downloaded binary to find out; `--expect-version` makes it require one
exact version. `--check` changes nothing and exits 0 up to date, 1 update
available, 2 error. See [Upgrading Fabric Safely](#upgrading-fabric-safely).

```sh
fabric ca init | install | uninstall | status
fabric cert <name>
```

A local certificate authority for names ending in `.fabric` and for `localhost`,
for a listener a browser or phone has to trust over https. `ca init` creates the
authority and trusts nothing; `ca install` makes this machine trust what it signs
(it asks first, `--yes` skips the prompt) and `ca uninstall` reverses that.
`cert <name>` writes a certificate and key for one name.

### Expose And Dial A Service

For example, expose a service listening on TCP port 8080 on machine B:

```sh
fabric expose demo-http --tcp 127.0.0.1:8080
```

On machine A, create a local listener that forwards to it:

```sh
fabric dial machine-b demo-http --tcp 127.0.0.1:9080
```

Clients on machine A can now use `127.0.0.1:9080`. The exposure persists in
fabric's config and returns when the daemon restarts, as does the dial listener
on machine A. Run `fabric unexpose demo-http` on machine B and
`fabric undial machine-b demo-http` on machine A when they are no longer wanted.

A client that is not fabric can reach an exposed service with only an iroh
endpoint. [docs/tunnel-wire.md](docs/tunnel-wire.md) describes the bytes it
speaks, which fabric keeps stable.

**8080 and 9080 above are examples, not recommendations.** Pick a port you have
checked, and remember that **availability is not permission**: a port being free
right now does not make it yours to take. On a machine you share, `lsof -i :<port>`
tells you what is listening at this instant and nothing about whose port it is.
If a port belongs to somebody's habitual workflow, take a different one — a
dial listener is a local choice and costs nothing to move.

### Check Connectivity Or Open A Shell

```sh
fabric ping <peer>
```

Connectivity and trust test. `fabric ping` dials the peer's built-in
ACL-gated echo protocol, sends a random nonce, verifies the same bytes come
back, and prints the round-trip latency. When available, it also reports whether
iroh used a direct, relay, or mixed path. Use this first when bringing up a new
machine. The peer must have granted this machine `echo` in its `allow` list;
without it the ping fails with `not permitted for service "echo"` (exit 77).

```sh
fabric shell <peer>
```

Open an interactive remote shell on a trusted peer over fabric. The server needs
the `shell` grant for the caller in `peers.toml`. The shell runs as the remote
daemon's user and uses the remote user's `$SHELL`. Current peers negotiate
resumable `fabric/shell/1`, so the same remote PTY survives a transient
transport drop. A new client
automatically falls back to the byte-compatible one-shot `fabric/shell/0`
protocol when the peer is running an older Fabric release.

Enabling shell is a security-sensitive opt-in. Keep each peer's `allow` list
tight. Remove `shell` from that peer's array and reload the file to turn shell
off.

```sh
fabric service install [--memory-max-mb N] [--macos-signing-identity SHA1]
fabric service status
fabric service uninstall
```

Install, inspect, or remove the OS user services. `install` starts/restarts the
daemon and its independent `fabric-sync` companion. It enables both services
for future user sessions. The companion owns file sync; the daemon delegates
to it over the local bridge.

That same standby process runs the engine and holds the state lease; when it
stops, configured entries report `runtime=unavailable` and the daemon serves
everything else.

`status` reports `fabric.service` and `fabric-sync.service` on Linux. It reports
`com.compoundingtech.fabric` and `com.compoundingtech.fabric-sync` on macOS.
`uninstall` stops the companion first, then the daemon. It removes only the
systemd or launchd artifacts, and on macOS the signed `Fabric.app` it built. It
leaves the fabric home, identity, peers, logs, and config in place.

No memory ceiling is set unless `--memory-max-mb` is passed, and
`--no-memory-max-mb` removes one that was. The shell and exec flags remain
accepted for compatibility, but they do not decide policy. Set one memory limit
only after validating that endpoint recycle can complete below that cap on the
target machine.

### Debug Transport Test Commands

These commands are hidden from normal help output and exist to validate the
resumable transport in live deployments.

```sh
fabric debug echo --socket /tmp/fabric-wan-echo.sock
```

Run a foreground Unix-socket echo service. Use this as the service behind a
generic `fabric expose` when the remote machine does not have `socat` or another
Unix-socket echo tool installed.

```sh
fabric debug unix-cat --socket <local-dial-sock>
```

Connect stdin/stdout to a Unix socket and keep that one local socket open. This
is useful for proving bytes resume over the same local connection after an iroh
attach drop.

```sh
fabric debug block-tunnels
fabric debug drop-tunnels
fabric debug unblock-tunnels
```

Reject new generic tunnel attaches, close active generic tunnel attaches, and
then allow attaches again. This is intentionally non-destructive: it does not
stop the daemon, and it does not affect the built-in `fabric shell` ALPN.

## File Sync

### What fabric syncs, and where it differs from git

A catalog should be carriable by either fabric or git, so the two must agree
about what a catalog *is*. Fabric syncs the attributes git tracks:

| | git | fabric |
| --- | --- | --- |
| file content | yes | yes |
| executable bit | yes | yes |
| symlinks | yes | **no** — skipped, and logged when skipped |
| modification time | no | recorded but never applied |
| other permission bits | no | no |

Two differences are worth knowing before you rely on either transport.

**A `chmod` on an already-synced file does not propagate.** Git propagates one:
a mode change rewrites the tree object and is a real commit. Fabric does not,
because a chmod alters no bytes — see the limitation below. A **new** file
carries its mode correctly.

**A same-content rewrite does not propagate at all.** Rewriting a file with
identical bytes and a new timestamp changes nothing fabric will send, so a
replica keeps its older mtime. **Do not read a replica's mtime as an activity
signal** — if you need a heartbeat, put the time in the file's bytes.

Both are the same limitation: fabric cannot propagate a metadata-only change,
because a change that alters no bytes never advances a logical version, and that
early return is what keeps applying a peer's content free of echo loops.



`fabric sync` keeps a folder converged with trusted peers. A declarative config
file lists sync *entries*; the running daemon watches each folder and syncs
changes to peers near-instantly over fabric's own transport. A tool or a human
just adds an entry and drops files in the folder.

The watcher reacts only to filesystem mutations (create, modify, and remove);
opening or reading files does not schedule sync work. Write bursts settle for
150 ms, while a continuously changing tree is coalesced into at most one
watcher-driven sync per two-second window. Inbound no-op sessions already queued
for the same durable folder generation reuse its pre-merge scan, and routine
sync-accept path snapshots are sampled in the default validation log.
Folder scans, materialization, and state persistence run on Tokio's bounded
blocking pool. Fabric holds the live node and disk locks only while it snapshots
or applies a completed phase, so filesystem latency does not stop other streams.
The sync engine receives explicit config and state paths instead of the daemon
home. It holds `<home>/sync/owner.lock` for its lifetime, so a second engine
fails before it reads or changes the same state.

The repository is a Cargo workspace whose daemon and sync companion ship
together. The core `fabric` crate is the daemon and CLI; of file sync it keeps
only what the daemon needs to authorize and forward sync streams and to report
status: the `syncs.toml` config and its validation, the `fabric sync` staging
commands, the local bridge, the wire framing with the unavailable reply, and a
few shared definitions. `fabric-config` holds the definitions the two share,
`fabric-service-api` the interface a built-in service implements, and
`fabric-stdio` (provisional) a bridge for writing an exec service. The
`fabric-sync` crate (`crates/fabric-sync`) is the engine and the supervised
companion process: the manifest algebra, a node's durable state,
the wire sessions, the folder watchers and passes, the state lease, and the
runtime that attaches to the daemon over the bridge. The daemon never builds
the engine; the companion owns sync. It takes the state lease, watches the
folders, and reaches every peer through the daemon. A companion started with
`--standby` does whichever the daemon it attaches to grants. With the companion
stopped, absent, or a different build, no file sync runs and nothing falls
back: status and doctor say `runtime=unavailable` with the reason, a peer
syncing toward the machine is told `unavailable`, and every other service runs
normally.

The `fabric/sync-ipc/1` Unix bridge carries the companion path. Two owner-only
sockets under `<home>/run/`: the daemon's `sync-ipc.sock` takes the companion's
peer lookups and outbound stream requests; the companion's
`sync-companion.sock` takes the daemon's inbound streams, status, reload, and
publish. Both check a nonce the daemon mints per process and hands the
companion over the control socket, with the daemon's node id as the sync
author. Control messages are bounded and versioned, then a stream carries raw
`fabric/sync/1` bytes.

`fabric status`, `fabric sync ls`, and `fabric doctor` report the sync owner and
companion state. `fabric sync ls` reads `syncs.toml` when the daemon is down. It
still lists every configured entry and marks runtime and drift as unavailable.

Entries live in an authoritative, hand-editable `syncs.toml` next to `peers.toml`
(`~/.config/fabric/syncs.toml` for the default home, `<home>/syncs.toml` with
`--home` or `FABRIC_HOME`):

```toml
[[sync]]
name   = "catalog"                # shared logical key: the SAME name on every machine
folder = "/abs/path/to/catalog"   # machine-local; may differ per machine
peers  = "*"                      # "*" = every peer in peers.toml, or ["workstation", "server"]
policy = "catalog"                # catalog | bus
# include = ["*.toml"]            # optional: only matching files sync (default: all)
```

Two machines are the *same* sync when they use the same `name`; their local
`folder` paths may differ. `peers = "*"` follows the `peers.toml` allow-list, so
sync only ever touches already-trusted peers — it adds no new trust surface.

### Policies

- `catalog` — union, newer-wins, and **a delete propagates**: a file present on
  any peer is present on all peers, and a file deleted on any peer is deleted on
  all peers. Tombstones are retained and never swept, so a delete cannot
  un-stick. Fabric does NOT restore a local deletion; git is the safety net for a
  file somebody still wanted.
- `bus` — union, newer-wins, and a delete propagates as a versioned tombstone.
  Tombstones are retained by default. Sweeping them is opt-in: set
  `FABRIC_TOMBSTONE_SWEEP_DAYS` in the daemon's environment, and only an entry
  with an explicit `peers` list sweeps, once every named peer has acknowledged
  the tombstone. `fabric sync ls` reports the sweep state per entry as `sweep=`.

Both policies propagate a delete, so the difference today is only whether a
tombstone may ever be swept. A tombstone inherited from an older build stays
authoritative under both policies: the stale bytes are removed, never revived.
If no node retains a copy, Fabric cannot reconstruct deleted content; recreate
the file deliberately.

Publication tools must treat every watcher-visible, included path as a durable
logical sync key. Stage temporary, backup, and partial files **outside the
configured sync folder** (on the same filesystem when an atomic rename is
required), then move only canonical final paths into the folder. Do not use a
sibling temporary name inside the synced subtree: either policy will propagate
that name as a real key, and deleting it later propagates that delete to every
peer.
Include globs scope which paths are keys; they do not make matching temporary
paths ephemeral.

Conflicts use logical versions, never filesystem mtime (which is unreliable
across machines). A higher logical version always wins. At the same version, a
Present update wins over a Tombstone delete, followed by deterministic
author/content-hash tie-breaks. For example, if two peers start from v1 while
offline, then one edits the file and the other deletes it, both operations are
v2 and the updated file intentionally reappears everywhere. If a peer deletes
that winning update afterward, the delete advances to v3 and removes it
everywhere under `bus`.

Fabric stores each entry's internal recovery data under
`<home>/sync/<sanitized-name>/`. `state.json` is the authoritative atomic record
of both the converged manifest—including bus tombstones—and the files last
observed on local disk; `manifest.json` is only a compatibility and inspection
projection. Do not edit, delete, or restore either file independently: losing
tombstones can resurrect deleted paths, while losing the observed-disk receipt
can make old physical bytes look like a new local update. A deliberate rollback
or downgrade must stop Fabric and restore the entire per-entry state directory
together with the matching Fabric binary and config, not only `manifest.json`.
A connected peer that still has a newer logical state can supersede that
rollback on the next reconcile.

### Sync Commands

```sh
fabric sync add <folder> --name <name> [--peers "*"|a,b] [--policy catalog|bus] [--include "*.toml"]
fabric sync ls
fabric sync ls --json
fabric sync rm <name-or-folder>
fabric sync reload
fabric sync stage <target> [--from <file>] [--entry <name>]
fabric sync staged [--entry <name>] [--json]
fabric sync publish <target>... | --all --entry <name> [--force]
fabric sync discard <target>... [--entry <name>]
```

`fabric sync add` is a convenience writer for `syncs.toml`; the file can also be
hand-edited or provisioned before the daemon runs. `fabric sync reload` applies
the file to a running daemon, mirroring `reload-peers`. The daemon serves and
dials sync over the reserved `fabric/sync/1` ALPN, gated by the same peer
allow-list as every other fabric protocol.

`fabric sync ls` reports `present` (logical files in the manifest),
`tombstones` (retained logical deletions), and `observed` (included paths in the
last durable local-disk receipt). `drift=clean` means the logical Present paths
and observed bytes agree. A `drift=WARNING` names `missing` Present paths,
`unexpected` observed paths whose manifest is tombstoned or absent, and
`mismatched` paths whose observed content hash differs from the logical Present.
`scan_issues` names existing paths that the last scan could not read as syncable
regular files. `stopped` names faults. `away` names roaming peers that the entry
will retry on its normal sync schedule. An away attempt does not add to
`reconcile_failures`.

A delete propagates only when a complete parent directory listing proves the
path is absent. An unreadable path remains present with an unknown state. A file
over 512 MiB is also present but not syncable: fabric does not read, hash,
overwrite, or send it. Reduce it to 512 MiB or less, or exclude it from the sync
entry. If it is later deleted, the next complete scan propagates that delete.
The per-entry `full_scans`, `inbound_noop_transactions`, and
`inbound_guarded_transactions` counters are monotonic while that name remains
continuously configured in the same daemon process. They let operators measure
whether inbound reconciliation selected the exact-manifest no-scan path or the
guarded scan/materialize path. Ordinary reloads preserve the counters; a daemon
restart or removing and later re-adding the name starts a new counter epoch.
`fabric sync ls --json` emits a stable array with all of those fields plus a
Boolean `drift` for automation.

### Stage a change before it publishes

In a synced folder the write is the publish. The moment bytes land on disk,
every peer receives them, so an edit made over several saves publishes each
save, and nothing can be reviewed before it crosses. Staging adds the missing
state: a change that exists, is complete, and has not been distributed.

```sh
fabric sync stage ~/catalog/docs/handbook.md      # prints the path to edit
$EDITOR ~/.local/share/fabric/staging/st2-declarations-default/docs/handbook.md
fabric sync staged                                 # review: state, hashes, both paths
fabric sync publish ~/catalog/docs/handbook.md     # one revision, one reconcile per peer
```

`stage` resolves the entry from the target path and the include globs, seeds
the staged copy from the published file when there is one, or from `--from`,
and records the published file's hash as the base. `staged` lists every staged
file with its state: `new` when nothing is published at the target, `edit` when
the published file is still the one it was staged against, and `stale` when
that file moved. `publish` refuses a stale file unless `--force`, so a change a
peer made under a staged edit is never overwritten by accident. `discard`
removes staged copies and touches nothing in the folder.

A staged file lives under `<fabric home>/staging/<entry>/`, never inside a
synced folder. That location is the whole guarantee. A daemon decides what to
publish from exactly two things, the folder it walks and the include globs in
its own `syncs.toml`, so no build that has shipped can publish a staged file,
including an older binary after a rollback. A daemon restart with staged files
publishes nothing. `stage` refuses when the staging tree would lie inside a
synced folder.

With the daemon running, `publish` hands the reviewed bytes to it, and the
daemon writes them under the entry's operation guard: one scan, one persist,
and one reconcile carries the whole set to each peer. Without a daemon, or
with one older than this command, `publish` writes each file atomically into
the folder itself and says so; the next scan records them, and a set can then
reach a peer in more than one reconcile. A crash in the middle of a multi-file
publish leaves the written files to publish on the next start and the rest
still staged; publish again to finish.

### Sync an st2 catalog safely

An st2 catalog mixes declarative fleet data, durable bus data, and strictly
machine-local runtime state. Do not make the catalog one broad sync entry.
Instead, configure these two positive allow-lists on **every** host:

```sh
ST2_CATALOG="${XDG_STATE_HOME:-$HOME/.local/state}/st2/default/catalog"

fabric sync add "$ST2_CATALOG" --name st2-declarations-default --peers "*" --policy catalog --include "_templates/**,agents/**/agent.kdl,plans/**"
fabric sync add "$ST2_CATALOG/agents" --name st2-bus-default --peers "*" --policy bus --include "**/resources/**,**/status"
```

The shell resolves `ST2_CATALOG` to an absolute, machine-local path. The path may
differ between hosts, but the logical names `st2-declarations-default` and
`st2-bus-default` must be identical everywhere. `--peers "*"` means every peer
already trusted by that host's `peers.toml`; to pin membership, replace it with
a comma-separated local selector such as `--peers "workstation,server"` on each
host. Peer aliases may differ between hosts even though the two sync names do
not.

The entries deliberately have different semantics:

- `st2-declarations-default` syncs only templates, `agent.kdl` declarations, and
  plans. It uses `catalog` policy because these files declare desired fleet
  membership. Retire an agent by editing its declaration (for example, setting
  its retirement field); do not express retirement by deleting the file.
- `st2-bus-default` syncs agent status plus everything below
  `resources/**`. That includes normal `resources/inbox`,
  `resources/archive`, `resources/context`, and `resources/links` paths. It uses
  `bus` policy so moves and deletions become tombstones and propagate instead
  of stale inbox or resource files reappearing.

> [!WARNING]
> PTY registries and process state are strictly machine-local and **MUST NEVER
> sync**. Never sync the entire st2 catalog. In particular, never include
> `$ST2_CATALOG/pty`, sockets, PIDs, locks, exec runtime state, logs, or
> temporary, backup, and partial files.
> Workspaces and hooks are provisioned separately unless a future explicit
> contract says otherwise. Never add a hidden `_syncproof` fixture; validate
> sync with ordinary agent resources and messages instead.

Positive includes are the safety boundary. When publishing an included file,
stage it outside the synced folder and move only its canonical final path into
place. A broader root, a catch-all include, or a watcher-visible sibling temp
file turns machine-local or partial state into a durable logical key.

After configuring every host, apply and check the live daemon:

```sh
fabric sync reload
fabric sync ls
fabric status
fabric ping <peer-name>
```

`fabric sync ls` must show the same two logical names and the same logical
Present/Tombstone counts on every host, with the local catalog paths and
intended peer selectors. In steady state `observed` equals `present` and
`drift=clean`. `fabric status` and `fabric ping` must show the selected peers
reachable.

For the default Fabric home, inspect the effective include lists and fail if
machine-local paths were added:

```sh
FABRIC_SYNCS="${XDG_CONFIG_HOME:-$HOME/.config}/fabric/syncs.toml"
FABRIC_STATE="${FABRIC_HOME:-$HOME/.local/share/fabric}/sync"

sed -n '1,200p' "$FABRIC_SYNCS"
if grep -Eq '_syncproof|catalog/pty|\.sock|\.pid|events\.jsonl|/logs?/' "$FABRIC_SYNCS"; then
  echo "unsafe st2 sync include in $FABRIC_SYNCS" >&2
  exit 1
fi

for state in \
  "$FABRIC_STATE/st2-bus-default/state.json" \
  "$FABRIC_STATE/st2-bus-default/manifest.json" \
  "$FABRIC_STATE/st2-declarations-default/state.json" \
  "$FABRIC_STATE/st2-declarations-default/manifest.json"
do
  test -f "$state"
  if grep -Eq '^[[:space:]]+"(pty|exec|run|logs?)/|\.sock"[[:space:]]*:|\.pid"[[:space:]]*:|events\.jsonl"[[:space:]]*:' "$state"; then
    echo "machine-local runtime key found in $state" >&2
    exit 1
  fi
done
```

No output from either failure branch is success. The state check intentionally
matches a root `pty/` key; an agent identity such as
`workstation/pty/resources/...` is ordinary allow-listed bus data, not the
sibling `catalog/pty` registry.

Use normal st2 operations for a harmless end-to-end check. On one host:

```sh
PROOF_IDENTITY="${ST_AGENT:?set ST_AGENT to the agent running this check}"
resource_ref="$(st2 resource add "https://github.com/compoundingtech/fabric" --title "st2 sync check" --tag "sync-check" --relation verification)"
message_file="$(st2 message send "$PROOF_IDENTITY" --subject "st2 sync check" -m "ordinary inbox item; verify on every host, then archive")"
printf 'identity=%s resource=%s message=%s\n' "$PROOF_IDENTITY" "$resource_ref" "$message_file"
```

On every host, including the origin, verify the same resource, inbox item, and
status:

```sh
st2 resource read "$PROOF_IDENTITY" "$resource_ref"
st2 message ls "$PROOF_IDENTITY" | grep -F "$message_file"
st2 status "$PROOF_IDENTITY"
```

Then archive the message once on the origin:

```sh
st2 message archive "$PROOF_IDENTITY" "$message_file"
```

On every host, the message must disappear from the inbox and appear once in the
archive:

```sh
if st2 message ls "$PROOF_IDENTITY" | grep -F "$message_file"; then
  echo "message still present in inbox" >&2
  exit 1
fi
st2 message ls "$PROOF_IDENTITY" --archive | grep -F "$message_file"
```

If a check has not converged yet, confirm `fabric status`/`fabric ping` first
and retry; do not weaken the include lists to make the proof pass.

## Declarative Peer Config

`peers.toml` is Fabric's allow-list file. It is intentionally human-editable
and can be provisioned before Fabric ever runs. Format 2 uses each peer's
`allow` array as the only policy source.

Fabric commands update this file in place. They preserve comments, spacing,
entry order, and changes to the generated header. Fabric writes the default
header only when it creates a new file.

Format 2 temporarily writes generated `allow_shell` and `allow_exec` mirrors.
A restored 0.2.5 binary uses them after an automatic update rollback. Format 2
readers ignore them and overwrite them from the peer arrays on each save.
Editing a mirror does not change policy.

Fabric migrates a legacy file with an intersection. A true old key preserves
only the matching grants already in peer arrays. A false or missing old key
removes the matching grants. Fabric names each removed grant and its reason,
then writes format 2 atomically. Fabric refuses the load if that write fails.

Each `[[peers]]` entry accepts:

- `id` (required): the peer's 64-character hexadecimal iroh NodeID.
- `name` (optional): a non-empty, unique local alias for commands such as
  `fabric ping workstation`.
- `addr` (optional): an iroh `EndpointAddr` hint whose `id` must match the
  peer's `id`.
- `roaming` (optional): whether this peer is expected to disconnect and return.
  It defaults to false.
- `dial_only` (optional): this machine may dial the peer and the peer may never
  use anything here; fabric keeps `allow = []` beside it. Set it with
  `fabric add --dial-only`. See
  [A host that runs code you do not trust](#a-host-that-runs-code-you-do-not-trust).
- `inbound_only` (optional): the peer only ever connects here, such as a phone:
  it is served under its `allow` list, and this machine never dials, probes or
  announces to it. Set it with `fabric add --inbound-only`. See
  [A peer that only dials in](#a-peer-that-only-dials-in).
- `allow` (optional): the service names this peer may reach. An omitted or
  empty list permits no service.

NodeIDs and names must be unique. Normal cross-machine setup should omit
`addr`; NodeID-based iroh discovery supplies the current addresses.

The same file accepts top-level `[[git_remotes]]` declarations. Each declaration
maps a logical remote name to an absolute host-local Git directory.

Trust is local and based on NodeID, not alias: `name` is only a command-line
label. Each machine must independently list the other NodeID. The `allow` list
grants named services such as `sync`, `shell`, `exec`, or an exposure name.
Anything unlisted is refused. No machine-level shell or exec gate exists in
format 2.

A file can grant no services to one peer and exact services to another:

```toml
[[peers]]
id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
name = "laptop"
roaming = true
allow = []

[[peers]]
id = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
name = "server"
allow = ["echo", "exec", "git/garden/read", "send-file", "shell", "sync", "web"]

[[git_remotes]]
name = "garden"
path = "/srv/git/garden.git"
```

Git grants use `git/<remote>/read` and `git/<remote>/write`. A shell, exec, or
pty grant gives no Git access. The `git/` namespace is reserved and cannot be
used by `fabric expose`.

An explicit address hint, mainly useful for deterministic tests, has this exact
TOML shape:

```toml
[[peers]]
id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
name = "workstation"

[peers.addr]
id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[[peers.addr.addrs]]
Relay = "https://relay.example.com/"

[[peers.addr.addrs]]
Ip = "203.0.113.10:11204"
```

Prefer generating hint data with
`fabric add <nodeid> <name> --addr-json "$(fabric addr)"` instead of writing it
by hand.

For the default home, install a prepared file and apply it without any
interactive command:

```sh
FABRIC_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/fabric"
install -d -m 755 "$FABRIC_CONFIG_DIR"
install -m 644 ./peers.toml "$FABRIC_CONFIG_DIR/peers.toml"
fabric reload-peers
fabric peers
fabric status
```

If the daemon is not running yet, omit `fabric reload-peers`; `fabric up`,
`fabric up --foreground`, and the managed service all read the file at startup.
With `FABRIC_HOME=/srv/fabric`, install it as `/srv/fabric/peers.toml` and use
that same environment for every Fabric command.

Configuration management such as Nix or Ansible can generate `peers.toml` and
`syncs.toml` per machine this way. The identity in `<home>/identity.toml` is the
one piece it must not generate: it is a per-machine secret. Let the daemon
create it on first start, or create it ahead of time with `fabric key gen --out`
and install it out of band.

Removing an entry and reloading refuses new connections from that NodeID and
ends the sessions it had open here. Narrowing its `allow` list ends its sessions
for the services it lost, attached or detached, and leaves its other services
alone. A Git request already running finishes; the next one is checked against
the new grants.

## Troubleshooting

### Sync stalls or "unknown peer" after a daemon restart

**Symptom.** `fabric ping`, `fabric status`, and `fabric shell` all report the
peer as reachable, yet anything that goes through a **dial** — `fabric dial`, or
a consumer built on one — fails on a loop, and
`~/.local/share/fabric/logs/service.err.log` shows
`dial socket connection failed: unknown peer "<peer>"`.

**Cause.** A peer-config **split** between the daemon and the CLI. `ping`/`status`
answer from the daemon's in-memory allow-list, but the dial/tunnel path
re-resolves the peer from `peers.toml` on disk each connection. If the daemon was
launched with a `--home` whose `peers.toml` is missing or empty while the CLI
writes to a different `peers.toml`, the dial path resolves nothing → the tunnel
never opens → the consumer's socket gets zero bytes and times out. A default-home
`fabric add`/`remove` could trigger the split by migrating peers to
`~/.config/fabric/peers.toml` and removing the legacy in-`--home` copy.

**Fix.** Make sure the peers file the daemon actually reads contains the peer,
then reload:

```sh
# Confirm the running daemon's --home (e.g. from `ps` or the service plist),
# then point every command at that same home so the CLI and daemon agree:
fabric --home <daemon-home> add <nodeid> <name>
fabric --home <daemon-home> reload-peers
fabric --home <daemon-home> status      # peer should now be reachable AND dialable
```

On current fabric an explicit `--home` equal to the default state root resolves
peers from `~/.config/fabric/peers.toml` (see [State](#state)), so a
service-launched daemon and the interactive CLI can no longer diverge this way.

## Provision And Go

Pre-generate a box identity on a trusted machine:

```sh
BOX_ID=$(fabric key gen --out box-identity.toml)
printf '%s\n' "$BOX_ID"
```

Write the new box's `peers.toml` with the peers it should trust:

```toml
[[peers]]
id = "existing-machine-node-id"
name = "workstation"
allow = ["echo"]
```

On every existing machine, add the new box to its canonical `peers.toml`:

```toml
[[peers]]
id = "<new-box-node-id>"
name = "new-box"
allow = ["echo"]
```

`allow = ["echo"]` is what lets the other side `fabric ping` this one and see it
as reachable in `fabric status`; a peer with no `allow` grants nothing. Add the
services each peer should really use (`shell`, `exec`, `sync`, an exposed name).

Replace `<new-box-node-id>` with the value printed in `BOX_ID`, deploy the file
with the machine's normal configuration-management or file-copy mechanism, and
run `fabric reload-peers` on a daemon that is already running.

Install the generated identity and prepared peer config on the new box before
first boot. For the default paths:

```sh
mkdir -p ~/.local/share/fabric ~/.config/fabric
install -m 600 box-identity.toml ~/.local/share/fabric/identity.toml
install -m 644 peers.toml ~/.config/fabric/peers.toml
fabric up
fabric ping workstation
```

If provisioning with `FABRIC_HOME=/path/to/fabric`, put both files in that
directory as `identity.toml` and `peers.toml`.

## Local Two-Node Test

The automated integration test is the canonical local walkthrough:

```sh
cargo test --test local_slice
```

It starts three fabric nodes in one process:

- node A exposes a dummy Unix-socket echo service under `pty-view`
- node B trusts node A, dials `pty-view`, and round-trips bytes through fabric
- node C has node A's address but is not trusted by node A, and is rejected before
  node A's local service sees a connection

For a manual run, use separate homes:

```sh
FABRIC_A=/tmp/fabric-a
FABRIC_B=/tmp/fabric-b

target/debug/fabric --home "$FABRIC_A" up
target/debug/fabric --home "$FABRIC_B" up

A_ID=$(target/debug/fabric --home "$FABRIC_A" id)
B_ID=$(target/debug/fabric --home "$FABRIC_B" id)
A_ADDR=$(target/debug/fabric --home "$FABRIC_A" addr)
B_ADDR=$(target/debug/fabric --home "$FABRIC_B" addr)

target/debug/fabric --home "$FABRIC_A" add "$B_ID" node-b --addr-json "$B_ADDR"
target/debug/fabric --home "$FABRIC_B" add "$A_ID" node-a --addr-json "$A_ADDR"
```

Start any Unix-socket echo service at `/tmp/fabric-a-echo.sock`, then:

```sh
target/debug/fabric --home "$FABRIC_A" expose pty-view --socket /tmp/fabric-a-echo.sock
target/debug/fabric --home "$FABRIC_B" dial node-a pty-view
```

The printed socket on node B is the local pipe a consumer connects to.

## Live WAN Reconnect Test

Use this procedure to validate Layer 1 over a real link between a laptop and a
remote server without restarting either daemon. Restarting the accept-side
daemon is intentionally not part of this test because it would lose the
server-side in-memory tunnel session.

On the server, start a generic Unix echo service in one shell:

```sh
fabric debug echo --socket /tmp/fabric-wan-echo.sock
```

In another server shell, expose it:

```sh
fabric expose wan-echo --socket /tmp/fabric-wan-echo.sock
```

On the laptop, dial the service and connect one long-lived local socket:

```sh
SOCK=$(fabric dial server wan-echo)
fabric debug unix-cat --socket "$SOCK"
```

Type `before` and press Enter; it should echo immediately. Then, on the server,
force a clean generic-tunnel drop and temporarily reject reconnects:

```sh
fabric debug block-tunnels
fabric debug drop-tunnels
```

Back in the laptop's `unix-cat` process, type `during-drop` and press Enter. It
should not echo while blocked, but the process and local socket should stay
open. Then unblock the server:

```sh
fabric debug unblock-tunnels
```

The `during-drop` bytes should arrive on the laptop over the same `unix-cat`
process. Type `after` and press Enter to confirm the reattached tunnel continues
to carry new bytes.

## Consumer Contract

A consumer such as `pty` should treat fabric as a local socket provider:

```text
pty ls --remote node-a
  -> asks fabric: dial node-a pty-view
  -> fabric prints /.../dials/<peer>-pty-view.sock
  -> pty connects to that Unix socket
  -> pty speaks its own pty-view protocol bytes
```

The consumer never imports iroh types, parses relay addresses, opens QUIC
streams, or implements allow-list checks. Only fabric owns those details.

## Architecture

```text
client machine                                      server machine

+------------------+                               +------------------+
| consumer process |                               | local service    |
| pty / app / tool  |                               | socket/tcp/exec  |
+--------+---------+                               +---------+--------+
         |                                                   ^
         | local Unix socket or TCP                          |
         v                                                   |
+--------+---------+       iroh direct or relay      +-------+--------+
| fabric daemon    |<===============================>| fabric daemon   |
| dial listener    |          QUIC + ALPN            | expose handler  |
| peer allow-list  |                                 | peer allow-list |
+--------+---------+                                 +-------+--------+
         |                                                   ^
         v                                                   |
+--------+---------+                                 +-------+--------+
| identity.toml    |                                 | identity.toml   |
| peers.toml       |                                 | peers.toml      |
| config.toml      |                                 | config.toml     |
+------------------+                                 +----------------+
```

The daemon owns one persisted iroh endpoint per fabric home. `<home>/config.toml`
stores persisted exposes and dials; `peers.toml` stores the peer allow-list and
each peer's grants. `fabric expose` registers an ALPN and a local Unix socket, TCP, or
exec target in the running daemon and, by default, writes it to `config.toml`.
On startup, the daemon restores those exposes before binding its accepted ALPN
list. Incoming iroh connections pass through an
`EndpointHooks::after_handshake` allow-list check before the daemon connects to
a socket/TCP target or spawns an exec target.

`fabric dial` registers a local Unix listener under `<home>/dials`. Each local
connection gets a random tunnel session id bound to the remote peer id. Generic
dials use a small framed byte protocol with offsets and ACKs, so unacked bytes
can be replayed after a real iroh attach loss while the local Unix socket stays
open. On the expose side, the Unix socket connection or exec child is bound to
that tunnel session, not to each transient iroh attach, so a reconnect resumes
the same local endpoint. If a detached session exceeds the server TTL, fabric
removes the session and kills/reaps its exec child.

Built-in `fabric shell` rides this resumable transport. It negotiates
`fabric/shell/1` and falls back to the legacy one-shot `fabric/shell/0` when the
peer does not offer it, so a mixed-version pair still works and only the newer
pair gets resumption. A shell that loses its transport briefly — a network blip,
a roaming peer, an endpoint recycle — reconnects to the *same* remote PTY and
replays unacked bytes, and the client prints a status line for the loss, each
reconnect attempt, and the resume.

The limit worth knowing before relying on it: resumption only survives an
outage shorter than the server's detached-session TTL, which defaults to **15
minutes** (`--server-session-detached-ttl-secs`). A closed lid over lunch keeps
its shell; a laptop left overnight does not. Past that window the server reaps
the PTY.

The window is 15 minutes because that is what the cost measures out to, not as a
round guess. An idle detached shell buffers nothing — 0 bytes across a full
detached window — so holding one costs a session struct and a PTY process and
nothing that grows with time.

A session still producing output is the expensive case, and it is bounded too.
The replay buffer stops at 4 MiB. Nothing acknowledges a detached session, so
the reader waits for buffer space that never frees and the remote process then
blocks writing to its own PTY. Measured directly, a runaway producer pins at
exactly 4 MiB and stays there. Retention is therefore bounded per session
regardless of how long this window is, and in aggregate by the server session
cap — 256 MiB at the default of 64 sessions.

Backpressure, not this TTL, is what bounds a runaway remote process. The TTL
bounds how long a session lives, not how much it holds.

Past the window, the client does not retry a session the server has already
refused: it reports `remote shell could not resume` and names the expired
session. Restarting the remote daemon has the same effect, because the session
store is in memory. What is lost in both cases is the PTY and its scrollback,
not just the connection; only outages shorter than the window resume in place.

The command itself does not end there. A shell that had answered before its
session was lost is replaced, in the same raw terminal: the client says
`starting a new shell`, asks its local daemon for a new session to the same
peer (and keeps asking once a second if that daemon is itself restarting), and
announces `new remote shell ... is ready` when the fresh PTY first answers.
Bytes typed between the loss and the first
answer are discarded and counted, never replayed: the new shell has a different
working directory and history from the one they were meant for. Ctrl-C while
disconnected ends the command with code 130. The replacement is bounded: if no
new shell answers within 5 minutes the client gives up with code 1. A session
that never answered ends the command as before, because that is what a refusal
looks like, and so does a session lost after stdin reached end of file, because
nobody is left to type. While a reconnect is in progress the daemon's status
lines overwrite one line on the terminal instead of scrolling the session away.

Whatever a session did to the terminal in front of you is undone when the
session ends, and before a replacement shell starts. A program inside the remote
shell that dies without cleaning up (an attach client whose daemon restarted, an
editor killed mid-screen) leaves your terminal in the alternate screen, with
mouse movement and focus changes arriving as escape sequences and the cursor
hidden; the remote prompt comes back, but on a terminal that is hard to use. The
client cannot see that program die. It can see every byte the session wrote,
so it keeps track of the private modes the session set and has not cleared
(alternate screen, bracketed paste, mouse and focus reporting, synchronized
output, cursor visibility, application cursor keys and keypad, auto-wrap,
origin mode), the application keypad and text attributes, and writes exactly
the matching resets: when the session exits, when it is lost and replaced (the
resets come before `starting a new shell`, so the new shell starts on a clean
terminal), on an error, and before the client re-raises a signal that ends it.
Termios is restored exactly on the same paths. A session that set nothing gets
no bytes. While the outer shell is still up and the inner program has died, the
terminal stays as that program left it: nothing reaches the client to act on,
and the reset belongs to the program that set the modes; `reset` at the remote
prompt, or leaving the shell, puts it back.

### Runtime peers and exact grants (provisional)

`fabric up --runtime-peers` enables daemon-owned, owner-scoped peer and exact
grant mutations on the control socket. Static peer input remains read-only;
mutation replies report any access still granted by static or other-owner
records. See the [runtime peer API](docs/runtime-peer-api.md) for transactions,
revisions, durable request replay and cancellation completion.
