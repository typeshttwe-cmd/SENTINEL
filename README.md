# SENTINEL

A desktop application for understanding the networks you run: which devices are on them, how much traffic your computer moves, and whether the path to the gateway is healthy. Written in Rust, with a React interface in a Tauri 2 window.

**Status: alpha.** Discovery, topology, monitoring, connection checks and the analysis of capture files work on Windows. The Linux code is written but has only been type-checked, not run. Live packet capture and further diagnostics are planned; see the [roadmap](docs/ROADMAP.md).

## What it does

**Discovery.** Lists devices from the operating system's neighbour cache, which sends no traffic. On request, it pings every address of a directly attached private network. Each device keeps its addresses, first and last sighting, your labels and notes, and a history of changes.

**Topology.** Draws devices grouped by IP network and exports the drawing as SVG.

**Monitoring.** Records throughput for every active interface, plus latency and packet loss to the gateway. History covers 1 minute to 7 days.

**Diagnostics.** Checks one host you name: name lookup, ping and a TCP connection. It explains what the results do and do not prove.

**PCAP Analyzer.** Opens PCAP and PCAPNG files of any size and shows traffic over time, protocols, conversations and single packets with their decoded fields and bytes. Filtered packets can be saved as a new file; the original is never changed. [Supported protocols](docs/PROTOCOLS.md)

## What it will not tell you

SENTINEL keeps observation and inference apart:

- A device that is only in the cache is labelled "Cache only". It counts as confirmed after it answers a ping or address resolution.
- Time without measurements is a break in the chart, never zero.
- A ping that could not be sent is not packet loss.
- Interface rates are not added together, because VPN traffic also passes through a physical interface.
- A protocol is named only when the packet's content matches it. Encrypted content stays encrypted.
- Topology lines mean "same IP network". They do not claim a cable or Wi-Fi link.

## Build

You need a current stable [Rust](https://rustup.rs) toolchain, [Node.js](https://nodejs.org) 22 or newer and [pnpm](https://pnpm.io). Windows also needs the Visual Studio C++ build tools. Linux packages are listed in [docs/LINUX.md](docs/LINUX.md).

```sh
pnpm install
pnpm dev      # run with live reload
pnpm build    # build the application and its installer
```

Set `SENTINEL_DATA_DIR` to an empty folder to keep a development run away from your real data.

## Test

```sh
pnpm --filter sentinel-frontend build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
pnpm --filter sentinel-frontend test
```

`cargo test` also regenerates the TypeScript types in `frontend/src/types`. Commit them when they change.

## Privacy

Everything stays on your computer in one SQLite file. SENTINEL has no accounts, telemetry or update checks. It sends network traffic in four cases only:

| Traffic | When |
| --- | --- |
| Ping to your gateway every 2 seconds | While monitoring, unless turned off |
| One ping per address of a local network | When you start a scan |
| Name lookups at your DNS server | After a scan, unless turned off |
| Name lookup, 4 pings and a TCP connection per address, 4 at most | When you check a connection |

It does not need administrator rights.

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Protocols](docs/PROTOCOLS.md) · [Windows](docs/WINDOWS.md) · [Linux](docs/LINUX.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
