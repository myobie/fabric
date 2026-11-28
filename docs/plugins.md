# Plugins

A plugin is a separate program that fabric hands an authenticated byte stream
to, together with the identity of the peer on the other end.

Fabric owns:

- service names, and which exposure answers each;
- `[[trust]]` grants per peer and service (`plugin:NAME`, `plugin:NAME/PART`,
  see [trust.md](trust.md));
- telling the plugin who the peer is and which parts it may use;
- opening streams on the client side (`fabric connect`, and the same thing
  from Rust through the `fabric-plugin` crate).

The plugin owns its protocol, and enforces its own parts. The plugins in this
repository ship in the same release archive as `fabric`: `install.sh` puts them
beside it and `fabric update` replaces them with it. A machine serves only the
ones it is told to (`fabric plugin add`); a plugin that is installed but not
added answers nobody.

The plugins in this repository:

| Plugin | Program | Client | Parts |
|---|---|---|---|
| exec | `fabric-exec` | `fabric exec PEER -- CMD…` | `run` |
| shell | `fabric-shell` | `fabric shell PEER` | `open` |
| send-file | `fabric-send-file` | `fabric send-file PEER PATH [--as NAME]` | `send` |
| git | `fabric-git`, `git-remote-fabric` | `git clone fabric::PEER/REPO` | `read`, `write`, `read:REPO`, `write:REPO` |
| mcp | `fabric-mcp` | `fabric mcp connect PEER NAME` | the MCP server's tool names |

Plugins can live anywhere. [smalltalk](https://github.com/myobie/smalltalk),
an inbox for agent sessions, ships `fabric-smalltalk` so `smalltalk send
agent@desk "hi"` lands in the `agent` mailbox on `desk`; its parts are
mailbox names (`plugin:smalltalk/agent`). See [its example](#smalltalk).

## Setting one up

Every plugin is one command, and the same thing written in `config.toml`.

```sh
fabric plugin add shell                      # serve fabric-shell as "shell"
fabric plugin add exec --name run-here       # an instance with another name
fabric plugin add git -- --repo dotfiles=/srv/dotfiles.git --root /srv/git
fabric mcp expose tools --allow-tools search,fetch -- my-mcp-server --stdio
fabric plugin add NAME --socket /run/my-plugin.sock   # a plugin's own server
```

```toml
# config.toml
[[exposes]]
protocol = "shell"            # the service name: grants say plugin:shell
plugin = "shell"              # runs fabric-shell
type = "exec"
argv = ["fabric-shell", "serve"]

[[exposes]]
protocol = "git"
plugin = "git"
type = "exec"
argv = ["fabric-git", "serve", "--repo", "dotfiles=/srv/dotfiles.git"]

[[exposes]]
protocol = "tools"
plugin = "mcp"
type = "exec"
argv = ["fabric-mcp", "serve", "--allow-tools", "search,fetch", "--", "my-mcp-server", "--stdio"]

[[exposes]]
protocol = "board"
plugin = "board"
type = "socket"
socket = "/run/board.sock"    # a long-running server; the peer header is always sent
```

A hand edit of `config.toml` takes effect at the next daemon start;
`fabric plugin add` and `fabric expose` apply at once.

Then grant it, as a command or in `peers.toml`:

```sh
fabric trust add node:<id> --allow plugin:shell
fabric trust key new fleet --allow plugin:git/read,plugin:exec
```

```toml
[[trust]]
who = "node:7b2e…"
allow = ["plugin:shell", "plugin:git/read:dotfiles"]
deny = ["plugin:exec/run"]
```

`fabric plugin list` lists the instances, `fabric plugin rm NAME` removes one,
and `fabric plugin parts NAME` lists the parts a grant can name. Parts are for
discovery only: a grant naming a part the plugin does not declare simply never
matches, and a whole-plugin grant covers parts added later.

## What a plugin gets

### Started once per stream (`type = "exec"`)

The daemon starts `argv` for each stream, like inetd. The program's **stdin
and stdout are the stream**: bytes the client writes arrive on stdin, bytes
written to stdout reach the client, and closing stdout ends the reply. Stderr
goes to the daemon's log. The stream survives transport loss the way every
fabric session does: the process keeps running and the client resumes.

The environment names the peer:

| Variable | Value |
|---|---|
| `FABRIC_PEER_ID` | the peer's node ID, as the handshake proved it |
| `FABRIC_PEER_NAME` | this machine's name for the peer (`[[trust]]` node rule), or empty |
| `FABRIC_SERVICE` | the service name the peer asked for (the instance name) |
| `FABRIC_PLUGIN` | the plugin's name (`shell` for `fabric-shell`) |
| `FABRIC_GRANTED_PARTS` | `all`, or the granted parts, comma separated (possibly empty) |
| `FABRIC_DENIED_PARTS` | parts denied by name, comma separated; they win over `all` |
| `FABRIC_HOME` | the daemon's home, so the plugin can call back into it |
| `FABRIC_CONTROL_SOCKET` | the daemon's control socket |
| `PATH` | fabric's own directory first, so `fabric` and other plugins resolve |

A plain `fabric expose NAME --exec -- CMD` (no plugin) gets the same peer
variables but no parts: it is granted whole, as `dial:NAME`.

The daemon ends a session (the client went away for good, or a reload took the
grant or changed the parts) with SIGTERM to the process group, and SIGKILL two
seconds later. A plugin that starts processes outside its own group, as the
shell plugin does for its PTY, cleans them up on SIGTERM and when stdin ends.

### A long-running server (`type = "socket"`)

The daemon connects to the Unix socket once per stream and writes one JSON line
before any of the peer's bytes:

```json
{"peer":"<node id>","name":"desk","service":"board","parts":{"all":false,"parts":["read"],"denied":[]}}
```

`parts` is absent for a plain `--peer-header` exposure. After the newline the
connection is the stream.

### The client side

`fabric NAME ARGS…` for a command fabric does not have runs `fabric-NAME ARGS…`
from `PATH` (fabric's own directory first), git style, in place of itself, with
`FABRIC_HOME` and `FABRIC_CONTROL_SOCKET` set and `FABRIC_JSON=1` when `--json`
came before the name. Exit status, signals and the terminal are the plugin's.

To open a stream, a client sends one line to the control socket and reads lines
back:

```
→ {"type":"connect","peer":"desk","service":"shell","wait_ms":120000}
← {"type":"waiting","waited_ms":1500,"delay_ms":2000}      zero or more, while the peer is away
← {"type":"connected"}                                      then the connection is the stream
← {"type":"error","message":"…","code":"peer_not_permitted_for_service","peer":"desk","service":"shell"}
```

The codes are fabric's (docs/errors.md): `peer_not_permitted_for_service` and
`peer_not_in_allow_list` are refusals, `service_not_exposed` means the peer
does not run that service, `peer_offline` and `unreachable` mean nothing
answered within `wait_ms`. `fabric connect PEER SERVICE` is this, joined to
stdin and stdout; it prints the error line and exits 77 for a refusal, 69 for
a fault.

## The `fabric-plugin` crate

```rust
// Server side, started per stream:
let peer = fabric_plugin::Peer::from_env()?;       // id, name, service, parts
if !peer.may("write") { /* refuse in your protocol */ }
// stdin/stdout are the stream.

// Server side, a socket server:
let peer = fabric_plugin::Peer::read_header(&mut connection).await?;

// Client side, from `fabric NAME …`:
let stream = fabric_plugin::connect("desk", "board").await?;   // tokio UnixStream
// or with progress while an away peer is waited for:
let stream = fabric_plugin::connect_with("desk", "shell", wait, |w| eprintln!("{w:?}")).await?;
```

A `ConnectError` carries the code, `is_refusal()`, the `exit_status()` fabric
would use, and the `line()` fabric would print. `print_parts` answers
`fabric-NAME parts [--json]`. `child_spawn` and `child_pipes` start commands
and read their output the way the daemon does (bounded spawns, pipe reads on
threads of their own); `spawn_in_caller_group` keeps a command in the plugin's
process group so ending the plugin's group ends it too.

## The plugins

### exec

`fabric exec PEER [--service NAME] -- CMD…` runs CMD with no terminal, streams
its stdout and stderr back separately, and exits with its exit code; a refusal
exits 126, the code `sh` uses for "found but cannot execute". The command sees
`FABRIC_EXEC=1` and `FABRIC_PEER=<caller's node id>`. It ends when the command
exits, even if something it started in the background still holds its pipes.

### shell

`fabric shell PEER [--service NAME]` opens a login shell on the peer's PTY, with
the local terminal in raw mode, resize, Ctrl-Z, and the terminal put back
exactly on exit or on a signal. While the peer is away it waits (two minutes by
default, `FABRIC_SHELL_CONNECT_DEADLINE_SECS`), saying what it waits for; Ctrl-C
stops the wait.

The session resumes across transport loss: the daemon's tunnel session carries
the stream and `fabric-shell serve` keeps the PTY. When the session cannot be
resumed (the remote daemon restarted, a sleep outlasted the detached TTL, or
the local daemon restarted), the client says so, puts the terminal back, and
starts a fresh shell in the same terminal. Input typed while disconnected is
discarded, never replayed into the new shell.

### send-file

`fabric send-file PEER PATH [--as NAME] [--json]` sends one file. It lands under
`<peer's home>/inbox/<sender's node id>/NAME`; the receiver decides where, and
refuses any name that would leave the inbox.

### git

`fabric-git serve` serves the repositories its arguments name: `--repo
NAME=PATH` (repeatable) and `--root DIR` (every repository directory under it,
`name` or `name.git`). A client clones, fetches and pushes with ordinary git:

```sh
git clone fabric::desk/dotfiles
git push                       # origin is fabric::desk/dotfiles
```

`git-remote-fabric` (installed next to fabric) opens a stream to the `git`
service on the peer (`FABRIC_GIT_SERVICE` names another instance), asks for the
repository, and then runs git's own smart protocol over it, so the server side
is `git upload-pack` or `git receive-pack` and nothing in between parses packs.
Fetching needs the part `read` or `read:REPO`; pushing needs `write` or
`write:REPO`.

### mcp

`fabric mcp expose NAME [--allow-tools a,b] -- CMD…` serves the stdio MCP
server CMD as service NAME. `--allow-tools` limits which tools are offered at
all. `fabric mcp connect PEER NAME` is a stdio MCP server to put in
`.mcp.json`:

```json
{"mcpServers": {"tools": {"command": "fabric", "args": ["mcp", "connect", "desk", "tools"]}}}
```

Per-tool grants: `plugin:NAME` grants every tool, including tools added later;
`plugin:NAME/TOOL` grants one; `deny = ["plugin:NAME/TOOL"]` removes one. The
proxy in front of the server shows a peer only its tools in `tools/list` and
answers `tools/call` for any other tool with a JSON-RPC error (`-32602`, "not
permitted to call tool"). Initialization, notifications, resources and prompts
pass through. A reload that changes a peer's parts ends its open sessions;
`fabric mcp connect` exits and the MCP client starts it again.

The same service answers Streamable HTTP, which is what `fabric edge` forwards
from claude.ai or ChatGPT: a stream that starts with an HTTP request line is
served as HTTP, anything else as newline-delimited JSON-RPC. HTTP is stateless:
each POST runs against a fresh server process, which the proxy initializes
itself unless the POST is `initialize`; replies are `application/json`, a POST
of notifications alone gets 202, and GET is 405 since nothing is pushed. Over
the edge the peer is the edge machine, so its rules decide the tools.

Future work: aggregating several MCP servers under one name.

### smalltalk

An example of a plugin outside this repository, in
[smalltalk](https://github.com/myobie/smalltalk) (its docs/fabric.md has the
details). `smalltalk fabric install` runs

```sh
fabric expose smalltalk --exec --plugin smalltalk -- /path/to/fabric-smalltalk serve --home /path/to/.smalltalk
```

which writes an ordinary `[[exposes]]` entry with absolute paths, so the
daemon needs neither `PATH` nor smalltalk's environment. Per stream,
`fabric-smalltalk serve` reads one JSON frame, checks the part (the mailbox)
against `FABRIC_GRANTED_PARTS` and `FABRIC_DENIED_PARTS`, stores the message
with `from` set to `<claimed sender>@<FABRIC_PEER_NAME, else FABRIC_PEER_ID>`,
answers one JSON line and exits. The sending side is `fabric connect PEER
smalltalk`, reading 77 as "not granted" and 69 as "try again later" (it
queues the message).

## macOS privacy permissions

On macOS a privacy grant (TCC) attaches to the process responsible for an
access. The service runs fabric as a signed app (see `fabric service install
--macos-signing-identity`), and a plugin the daemon starts, and every command
the plugin starts, is still a descendant of that app with no responsible
identity of its own, so grants keep attaching to the app across updates. The
app bundle holds only `fabric`; plugins are found next to the installed binary
the bundle mirrors (launchd's argv[0]), not inside the bundle.
