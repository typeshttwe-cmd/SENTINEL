# Roadmap

Phases follow the master plan. An item is checked only when it works and has tests.

## Alpha

**Phase 0: Foundation**

- [x] Workspace, desktop shell, design system, logging, error handling
- [x] CI definition for Windows and Linux
- [ ] First green CI run on both systems

**Phase 1: Platform**

- [x] Interface list, metadata and counters on Windows
- [x] Detection of Npcap or libpcap and of elevated rights
- [ ] Same on Linux: written and type-checked, not yet run

**Phase 2: Discovery**

- [x] Neighbour cache, device inventory, history, labels and groups
- [x] Vendor names from an imported IEEE list
- [x] Topology by IP network, SVG export
- [x] Ping sweep of private networks, tested with a simulated network
- [ ] Sweep verified on a real network
- [ ] IPv6 neighbours on Linux, which needs netlink
- [ ] Topology snapshots and PNG export

**Phase 3: Monitoring**

- [x] Throughput, latency and loss with stored history
- [x] Sessions that survive a crash
- [ ] Latency verified against a real gateway
- [ ] Soak test of 24 hours or longer
- [ ] Active connections

## Beta

- **Phase 4: Capture engine.** Npcap and libpcap backends, sessions, PCAP export.

Phases 5 to 7 began before phase 4, because they need no capture driver.

**Phase 5: Protocols**

- [x] Bounds-checked dissectors, tested with random damage and every possible cut
- [x] Packet inspector with fields and bytes
- [x] Conversations from capture files
- [ ] Coverage-guided fuzzing
- [ ] DHCP, NTP and QUIC
- [ ] TCP stream reassembly

**Phase 6: PCAP studio**

- [x] Streaming PCAP and PCAPNG readers, statistics, filters and export
- [ ] Verified with a collection of real captures from other tools
- [ ] Comparing two captures, filtering by time

**Phase 7: Diagnostics**

- [x] Name lookup, ping and TCP connection to one host, with conclusions
- [ ] Traceroute, MTU and DNS server comparison
- [ ] IPv6 ping
- [ ] Saved reports

## 1.0 and later

- **Phase 8: Security insights and analytics.**
- **Phase 9: Plugins.**
- **Phase 10: Release engineering.**
