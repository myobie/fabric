# Tests

`cargo test --workspace` runs everything. CI runs each `tests/*.rs` target in
its own step (see `.github/workflows/test.yml`); a new target needs a new step,
and a check fails the build when one is missing.

## The multi-node harness

`tests/support/mesh.rs` starts real `fabric daemon` processes, the built
binary, on this one machine. Use it for anything that crosses machines: it is
the closest thing to a fleet a test can have.

- Each node has its own home under a short `/tmp/fmXXXX/nN` directory (Unix
  socket paths are limited to about 104 bytes) and runs in its own process
  group.
- Networking is hermetic. The mesh runs an iroh relay and a pkarr discovery
  relay on loopback in the test process, and writes `[network] relays`,
  `extra_ca_roots` and `discovery` into every node's `config.toml`. Nodes find
  each other by ID alone, as on a real fleet; nothing reaches n0.
- `PATH` for each daemon and each command starts with the target directory, so
  `fabric-<plugin>` binaries built in this workspace resolve like installed
  plugins.
- Every wait polls a condition with a deadline (`support::mesh::WAIT`) and
  fails naming what it waited for. There are no fixed sleeps.
- Dropping the `Mesh`, including during a panic, kills every daemon's process
  group (and so any plugin servers it started) and deletes the homes. A failed
  command's error includes the tail of that node's daemon output.

```rust
mod support;
use support::mesh::{Mesh, stdout};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn example() -> anyhow::Result<()> {
    let mesh = Mesh::start(2).await?;
    let (server, client) = (mesh.node(0), mesh.node(1));
    mesh.trust(server, client, &["dial:upper"]).await?; // a node rule on server
    mesh.trust(client, server, &[]).await?;
    server.ok(&["expose", "upper", "--exec", "--", "tr", "a-z", "A-Z"]).await?;
    let output = client.connect_with_input(server, "upper", b"hi\n").await?;
    assert_eq!(stdout(&output), "HI\n");
    Ok(())
}
```

The pieces:

| Call | Does |
|---|---|
| `Mesh::start(n)` / `mesh.add_node()` | start nodes, wait until each answers and is published |
| `node.ok(args)` / `node.run(args)` | run `fabric --home <node> args…`; `ok` fails on a non-zero exit |
| `node.run_with_input(args, bytes)` | the same with stdin |
| `node.command(args)` / `node.program(prog, args)` | a configured `tokio::process::Command` to drive yourself |
| `mesh.trust(on, peer, allow)` | `fabric add` a node rule on `on` for `peer` |
| `mesh.join_by_key(hub, joiners, name, allow)` | `fabric trust key new` on the hub, `import --accept` on each joiner, wait for every admission |
| `node.write_peers(text)` / `node.reload()` | the file equivalent, then `fabric reload-peers` |
| `node.stop()` / `start()` / `restart()` | daemon lifecycle |
| `wait_until(what, check)` | poll a condition |

Tests outside this repository (a plugin's own end-to-end test) get the same
hermetic networking from `fabric-test-network` (in `crates/fabric-testbins`,
not shipped): `fabric-test-network --dir DIR` runs the loopback relay and
pkarr relay, prints one JSON line whose `network` field is the `[network]`
section to put in each node's `config.toml`, answers `GET
<discovery>/published/<node id>` with 200 once that node has published, and
exits when its stdin closes. smalltalk's `tests/fabric_e2e.rs` uses it.

Run one target with `cargo test --test mesh`. Targets that start daemons run
with `--test-threads=1` in CI.
