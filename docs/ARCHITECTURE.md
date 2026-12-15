# Architecture

SENTINEL is a modular monolith: one process, split into crates with one-way dependencies.

```
frontend (React)
    │  typed commands and events
apps/desktop (Tauri shell: commands, scan and monitoring lifecycles)
    ├── sentinel-platform     operating-system calls
    ├── sentinel-discovery    sweep, observations, vendor lookup
    ├── sentinel-monitoring   sampling engine, rate calculation
    ├── sentinel-diagnostics  checks of a single host
    ├── sentinel-storage      SQLite
    └── sentinel-pcap         capture files: reading, statistics, filters
            └── sentinel-protocols    packet dissection
```

The first five crates depend on `sentinel-core`, which holds domain types and safety rules and does no I/O. The last two depend on neither it nor each other's callers, so they can be tested and fuzzed alone.

`sentinel-discovery` and `sentinel-monitoring` never call the operating system themselves. They receive it as a function or trait, so their tests run without a network. `sentinel-diagnostics` receives ping the same way, and uses Tokio for name lookups and TCP connections.

More crates from the plan (capture, security insights and others) will be added with their first working feature, not before.

## Decisions

**Blocking platform calls.** Functions in `sentinel-platform` block. Callers run them on Tokio's blocking threads, which keeps the platform code simple and the window responsive.

**Bounded everything.** Monitoring events pass through a channel of 16. If storage falls behind, sampling waits; the next sample then covers the longer interval. A sweep runs at most 32 probes at once. Chart queries return at most 2,000 points.

**Measured intervals.** Rates divide by the time that actually passed according to a monotonic clock, not by the configured interval. A counter that goes backwards produces a gap.

**Sweep limits live in a type.** `SweepTarget` can only be created for a private IPv4 network that is directly attached and has at most 1,022 addresses. The sweeper accepts nothing else, so no code path can scan an arbitrary network.

**Device identity.** A device is identified by its MAC address, or by interface and IP address while no MAC address is known. One device can have many addresses. Two consequences follow:

- A phone that changes its private MAC address appears as a new device.
- Inventories from two networks that reuse the same addresses stay separate as long as MAC addresses are known.

**Capture files stay on disk.** Opening a file reads it once, keeping statistics of fixed maximum size and a checkpoint every 2,000 packets. Lists and details read packets again from the nearest checkpoint. A file that changed in between is refused. One list request examines at most 500,000 packets, so a rare match never blocks for long.

**One parser, two outputs.** Lists and the packet inspector use the same dissectors. The inspector only adds a description of each field, so the two cannot disagree.

**Files are chosen in Rust.** No command accepts a path. Imports and exports open a system dialog from the Rust side, so a compromised page could not read or write files on its own.

**Generated contracts.** TypeScript types come from the Rust types through `ts-rs`. CI fails if the committed files are out of date.

**Own chart component.** Charts are a small SVG component instead of a library. It breaks lines where nothing was measured, and offers a keyboard-accessible readout and a table.

## Data

One SQLite database in write-ahead mode, with embedded migrations.

| Table | Content | Kept |
| --- | --- | --- |
| `devices`, `device_addresses`, `device_events` | Inventory | Until you forget a device |
| `interface_metrics`, `latency_samples` | Measurements | Retention period, 7 days by default |
| `monitoring_sessions` | When monitoring ran | Retention period |
| `interfaces` | Names of interfaces seen while monitoring | Always |
| `application_settings` | Preferences | Always |

Never edit a released migration. Add a new one.
