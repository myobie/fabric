# Trust: admission keys and `[[trust]]` rules

Status: implemented (rules, keys, members, the admission handshake, the
daemon join loop and `fabric trust …`). `peers.toml` holds `[[trust]]` rules
and nothing else. There is one format and no migration from older ones.

## The idea in one paragraph

A machine gets into a mesh by proving it holds an **admission key**. Every
machine decides for itself what holders of that key may do, with a `[[trust]]`
rule naming the key. When a machine proves a key, it is recorded by its node ID
as a **member admitted by that key**, and its grants are looked up from the
key's rule *at the time of each request*. Editing the rule changes every
member's access, and deleting the rule removes every member at once. Rules can
also name a single node, for exceptions such as shell access on your main
machine, or to deny one node.

## Two ways to do everything

Everything here can be set up two ways: by running a command, or by writing
files. The command writes the same file you would write by hand. Provisioning a
server is often just writing files.

| Action | Command | File |
|---|---|---|
| Accept holders of a key | `fabric trust add key:<id> --allow plugin:smalltalk,dial:web` | a `[[trust]]` rule in `peers.toml` |
| Hold a key (and join with it) | `fabric up --key <ticket>` or `fabric trust key import <ticket>` | `<home>/keys/<name>.key` |
| Create a key | `fabric trust key new <name> [--allow …]` | prints a ticket; also adds the accepting rule |
| Trust one node, give it more, or deny it | `fabric add <id> [name] --allow plugin:shell`, `fabric trust add node:<id> --allow plugin:shell` / `--deny '*'` | a `[[trust]]` node rule |
| Stop trusting one node | `fabric remove <id or name>` or `fabric trust rm node:<id>` | delete the rule |
| Remove a key and all its members | `fabric trust rm key:<id>` | delete the rule |

## `[[trust]]` rules

They are the whole of `peers.toml`. The file has no other top-level field,
and a rule has no fields but the ones below: anything else is an error that
names the field, never something silently ignored.

```toml
[[trust]]
who = "key:9f3c…"            # holders of the fleet key
name = "fleet"
allow = ["echo", "plugin:smalltalk", "plugin:send-file", "plugin:git/read"]

[[trust]]
who = "key:41aa…"            # cloud agent sessions
name = "cloud"
allow = ["plugin:smalltalk/agent"]   # may deliver mail to the agent mailbox only
expires = "2026-12-31T00:00:00Z"
ephemeral_after = "24h"      # forget members idle this long
max_members = 20

[[trust]]
who = "node:7b2e…"           # my main machine
name = "desk"                # `fabric shell desk` resolves to it
allow = ["echo", "plugin:shell", "plugin:exec", "plugin:git"]

[[trust]]
who = "node:41c0…"           # a laptop
name = "laptop"
roaming = true               # away is normal, not a failure
allow = ["echo", "plugin:exec"]
deny = ["plugin:exec/run"]   # the plugin, but not that part

[[trust]]
who = "node:c1c1…"           # a CI runner: dial it, never let it in
name = "ci"
dial_only = true

[[trust]]
who = "node:f0f0…"           # a phone: it connects here, never dialled
name = "phone"
inbound_only = true
allow = ["echo", "dial:web"]

[[trust]]
who = "node:dead…"
deny = ["*"]
```

- `who` is `key:<public key>` or `node:<node id>`, both in hex as iroh prints
  them.
- `name` is a label. On a `node:` rule it is also the name commands accept for
  that peer (`fabric shell desk`, an edge route's `peer = "desk"`), so node
  rule names are unique. Policy never keys on it.
- `allow` and `deny` name what they grant in one of these forms (anything
  else, such as a bare `shell`, is an error that says which form to use):
  - a **core capability** of fabric itself, by its bare name. There is one:
    `echo`, the built-in ping that `fabric ping` and `fabric status` use.
  - `dial:NAME`: a plain exposure, a socket, TCP or `--exec` service made with
    `fabric expose NAME` and no plugin.
  - `plugin:NAME`: every part of the plugin instance served as `NAME`,
    including parts it adds later.
  - `plugin:NAME/PART`: one part of it, such as `plugin:git/read`,
    `plugin:git/write:dotfiles`, or an MCP tool, `plugin:tools/search`.
    `fabric plugin parts NAME` lists them; a part the plugin does not declare
    is not an error, it simply matches nothing.
  - `"*"`, in `deny` only: everything.

  There are no other wildcards. An omitted `allow` grants nothing.
- `addr`, `roaming`, `dial_only` and `inbound_only` are only valid on `node:`
  rules. `addr` is an iroh `EndpointAddr` dial hint whose `id` must be the
  node's. `dial_only` and `inbound_only` cannot both be set.
- `expires`, `ephemeral_after` and `max_members` are only valid on `key:` rules.
- Two rules with the same `who` are an error.

A `node:` rule is what `fabric add` writes and `fabric remove` deletes, so
`fabric add <id> desk --allow plugin:shell` and `fabric trust add node:<id>
--label desk --allow plugin:shell` produce the same rule. `fabric trust add` on an existing
node rule replaces its grants and keeps its address hint and direction.

### Deciding a request

For node `N` asking for service `S` (`echo`, `dial:NAME` or `plugin:NAME`):

1. Collect the rules that apply to `N`: the `node:N` rule, if any, and the
   `key:K` rule if `N` is a member admitted by `K` and that rule exists and has
   not expired.
2. If any of them denies `S` or `"*"`, refuse. **Deny always wins.**
3. If any of them allows `S`, permit it; for a plugin, allowing any of its
   parts lets the stream in. Grants add up across the rules that apply.
4. Otherwise refuse: "not permitted" if some rule applied, "not trusted" if
   none did.

For a plugin, the daemon then tells the plugin which parts `N` may use:
`all` if some rule allows `plugin:NAME`, otherwise the parts allowed by name,
and the parts denied by name, which win over both. The plugin enforces them
(docs/plugins.md). A reload that changes a peer's parts ends its sessions with
that plugin, as a reload that takes a grant away does.

A `dial_only` node rule applies to nothing: the node is never let in and
granted nothing, whatever its `allow` or a key says.

A member whose key rule is gone, or has expired, is no longer trusted at all,
unless a `node:` rule names it.

## Admission keys

An admission key is an Ed25519 keypair, the same kind of key iroh uses for node
identity. Its public key is its ID. Machines that **accept** a key store only
the public key, in a rule, so reading their config does not let anyone join.
Machines that **hold** a key store the secret key.

### The ticket

A ticket is the one string you paste into a new machine:

```
fabrickey1<base32: version, name, secret key, bootstrap node ids>
```

The bootstrap node IDs are machines that accept the key and that a new member
dials first. A ticket is a secret: anyone with it can join, with whatever the
key's rules allow.

### The key file

`<home>/keys/<name>.key`, mode 0600:

```toml
name = "fleet"
secret = "<hex>"
bootstrap = ["<node id>", "<node id>"]
```

Holding a key and accepting it are separate. Most machines in a fleet do both.
A cloud session holds the cloud key without accepting cloud-key holders itself.

A running daemon picks up a key that becomes held or accepted (`fabric trust
key new | import`, `fabric trust add`, or a hand edit followed by `fabric
reload-peers`) at once: its join loop handshakes with every target again, so
both sides record each other without a restart.

## The admission handshake

It runs on its own ALPN, `fabric/admit/1`. That is the one protocol a node with
no trust at all may connect with. iroh has
already authenticated both node IDs when the stream opens.

Each side proves the keys it holds to the other, so a fleet member that joins
is also accepted by the fleet members it joins through:

```
client → server  Hello { nonce_c, offers: [key id …] }
server → client  Challenge { nonce_s, wants: [key ids the server accepts], proofs: [server's proofs for keys the client offered] }
client → server  Proofs { proofs: [client's proofs for keys the server wants] }
server → client  Result { admitted_by: key id | none, members: [node ids admitted by that key] }
```

A proof for key `K` is an Ed25519 signature by `K`'s secret over:

```
"fabric-admit-v1" || key id || prover node id || verifier node id || nonce_from_verifier || nonce_from_prover
```

Including both node IDs ties a proof to this pair of machines, so it cannot be
replayed to a third machine. Including both nonces means it can't be replayed
later either. The verifier checks the signature, checks the rule exists, has not
expired and is not full, then records the prover.

The `members` list in the result tells the new machine which other nodes it can
admit itself to with the same key. It dials each of them and runs the same
handshake. The server only shares that list with a node that has just proved
the key.

## Members

The members a machine has admitted are kept in
`<state>/trust-members.toml`. That's runtime state, written atomically, never
edited by hand:

```toml
[[member]]
node = "<node id>"
key = "<key id>"
admitted_at = "2026-11-26T12:00:00Z"
last_seen = "2026-11-26T12:30:00Z"
```

- A member that proves a second key moves to it: one key per member at a time.
- `ephemeral_after` drops members not seen for that long.
- `max_members` refuses new admissions once that many members of the key are
  live.
- Removing a key's rule leaves its member records in place, but they grant
  nothing. Re-adding the rule restores them. `fabric trust prune` deletes them.

## What this replaces

These are gone:

- `fabric join` over ssh.
- `--runtime-peers` mode, its control-socket API and daemon pairing codes
  (the `fabric/pair/1` ALPN).

- `[[peers]]` entries, the `format` field, `allow_shell`/`allow_exec` and
  every migration from an older layout. A node is trusted by a `node:` rule.

Hand-editing node IDs into `peers.toml` is no longer the normal way to join.
It stays as `node:` rules, written by hand, by `fabric add`/`fabric remove`
or by `fabric trust add/rm`, for exceptions and machines that should accept
nobody new.

## Testing

- **Unit:** rule parsing and validation, the decision table above, the proof's
  domain separation (wrong key, wrong node, wrong nonce, swapped roles all
  fail), ticket and key-file round trips, member expiry and caps.
- **Integration:** two and three in-process endpoints with relays disabled.
  - a holder joins and gets exactly its key's grants
  - members learn of each other through the member list
  - removing the rule cuts access
  - an expired key admits nobody
  - a `node:` deny overrides a key grant
