# Contributing

Build instructions are in the [README](README.md); the crate layout is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Before opening a pull request, run:

```sh
pnpm --filter sentinel-frontend build
pnpm --filter sentinel-frontend test
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Rules

1. Never show invented data. Missing values stay missing, and guesses are labelled as guesses.
2. No controls without a function, and no empty modules for later.
3. Queues, results and imported files need a limit.
4. Keep platform code in `sentinel-platform`. Text parsers belong in pure functions that can be tested on any system.
5. Avoid `unsafe`. Where it is needed, explain why it is sound in a `SAFETY` comment.
6. Use `unwrap` only in tests.
7. Never edit a released migration.
8. Tests must not depend on the network they run in, or send traffic beyond loopback.
