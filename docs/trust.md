# Trust: admission keys and `[[trust]]` rules

Status: implemented on the `trust` branch (rules, keys, members, the
admission handshake, the daemon join loop and `fabric trust …`). Not yet:
folding `[[peers]]` into `[[trust]]`. Replaces joining over ssh and
hand-editing node IDs as the default way machines join a mesh. Old formats and
the ssh `fabric join` path were dropped, not migrated.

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
| Accept holders of a key | `fabric trust add key:<id> --allow smalltalk,mcp` | a `[[trust]]` rule in `peers.toml` |
| Hold a key (and join with it) | `fabric up --key <ticket>` or `fabric key import <ticket>` | `<home>/keys/<name>.key` |
| Create a key | `fabric key new <name> [--allow …]` | prints a ticket; also adds the accepting rule |
| Give one node more, or deny it | `fabric trust add node:<id> --allow shell` / `--deny '*'` | a `[[trust]]` rule |
| Remove a key and all its members | `fabric trust rm key:<id>` | delete the rule |

## `[[trust]]` rules

They live in `peers.toml`, next to the existing `[[peers]]` entries that
`fabric add` writes today. `[[peers]]` entries are node rules under another
name and will be folded into `[[trust]]`.

```toml
[[trust]]
who = "key:9f3c…"            # holders of the fleet key
name = "fleet"
allow = ["smalltalk", "mcp", "send-file"]

[[trust]]
who = "key:41aa…"            # cloud agent sessions
name = "cloud"
allow = ["smalltalk"]
expires = "2026-12-31T00:00:00Z"
ephemeral_after = "24h"      # forget members idle this long
max_members = 20

[[trust]]
who = "node:7b2e…"           # my main machine
allow = ["shell", "exec"]

[[trust]]
who = "node:dead…"
deny = ["*"]
```

- `who` is `key:<public key>` or `node:<node id>`, both in hex as iroh prints
  them.
- `allow` and `deny` name services exactly, as `[[peers]].allow` does. `deny`
  also accepts `"*"`. There are no other wildcards.
- `expires`, `ephemeral_after` and `max_members` are only valid on `key:` rules.
  A `node:` rule that carries them is an error, not silently ignored.
- Two rules with the same `who` are an error.

### Deciding a request

For node `N` asking for service `S`:

1. Collect the rules that apply to `N`: the `node:N` rule, if any, and the
   `key:K` rule if `N` is a member admitted by `K` and that rule exists and has
   not expired.
2. If any of them denies `S` or `"*"`, refuse. **Deny always wins.**
3. If any of them allows `S`, permit it. Grants add up across the rules that
   apply.
4. Otherwise refuse: "not permitted" if some rule applied, "not trusted" if
   none did.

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

Hand-editing node IDs into `peers.toml` is no longer the normal way to join.
It stays as `[[peers]]` entries and `fabric add`/`fabric remove`, for
exceptions and machines that should accept nobody new.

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
