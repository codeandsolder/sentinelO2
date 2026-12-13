# Open Hub

The open SentinelO2 Hub shares the agent protocol in this repository. The
portable core owns host routing, request and response policy, tool projection,
idempotency, job tracking, and host-to-host transfer orchestration. The native
and Worker crates adapt the core to their respective socket, storage, and
timer APIs. The default agent deployment still connects to the official Hub
unless a different Hub URL is configured.

## Native reference server

```sh
cargo build --locked --release -p sentinel0-hub-native
cargo run --locked -p sentinel0-hub-native -- --help
```

Use `--listen <IP:PORT>` (default `127.0.0.1:8788`) and an absolute
`--database <PATH>` (default `sentinel0-hub.sqlite3`). Enrollment and API
tokens are supplied by the existing deployment configuration; tracing uses
`RUST_LOG`. The native adapter is the reference implementation and
differential-test oracle. Treat it as a bounded deployment, not a complete
hosted-service replacement.

## Cloudflare Worker

The root `wrangler.toml` retains the existing Worker name, Durable Object
binding and migration history. Run Worker build/deployment commands from the
workspace root using the existing authenticated Cloudflare tooling.
`worker-build crates/sentinel0-hub-worker --release --out-dir ../../build`
is the configured build command. Install the pinned toolchain's
`wasm32-unknown-unknown` target before building. Do not rename the Worker or
its Durable Object bindings when changing the Git repository name.

## Validation

```sh
cargo test --locked -p sentinel0-hub-core -p sentinel0-hub-native
cargo clippy --locked -p sentinel0-hub-worker --target wasm32-unknown-unknown --all-targets -- -D warnings
```

Native integration tests exercise real WebSocket agents, response correlation,
multiple chunks, rejected acknowledgements, incorrect frames, cleanup and
empty files. The portable core's tests cover shared request and protocol policy.
