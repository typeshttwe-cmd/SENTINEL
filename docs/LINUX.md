# Linux

> The Linux code compiles but has not been run on a real system. Please report what you find.

## Build requirements

Debian and Ubuntu:

```sh
sudo apt install build-essential pkg-config libssl-dev libwebkit2gtk-4.1-dev librsvg2-dev libxdo-dev libayatana-appindicator3-dev
```

For other distributions, see the [Tauri prerequisites](https://tauri.app/start/prerequisites/).

## Sources

| Purpose | Source |
| --- | --- |
| Interfaces and counters | `getifaddrs`, `/sys/class/net` |
| Gateways | `/proc/net/route`, `/proc/net/ipv6_route` |
| DNS servers | `/etc/resolv.conf`, which is system-wide and may name a local resolver |
| Neighbour cache | `/proc/net/arp` |
| Ping | Unprivileged ICMP sockets |

## Limitations

- `/proc/net/arp` does not say whether an entry is fresh. Cached devices are therefore never shown as confirmed; only a ping reply confirms them.
- IPv6 neighbours are not listed. That needs netlink.

## Pings are denied

Unprivileged ICMP must be allowed for your group. Most distributions do this. Check it with:

```sh
sysctl net.ipv4.ping_group_range
```

If the range is `1 0`, nobody may send pings. To allow every group until the next restart:

```sh
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

## Packet capture

Live capture is not implemented yet; opening capture files is and needs no extra rights. It will need libpcap and the `CAP_NET_RAW` capability. Settings shows whether both are present.
