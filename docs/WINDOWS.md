# Windows

SENTINEL targets Windows 10 and 11 and runs without administrator rights.

| Purpose | API |
| --- | --- |
| Interfaces, addresses, gateways, DNS servers | `GetAdaptersAddresses` |
| Counters | `GetIfEntry2` |
| Neighbour cache | `GetIpNetTable2` |
| Ping | `IcmpSendEcho2Ex` |

Data is stored in `%LOCALAPPDATA%\dev.sentinel.studio`, with logs in its `logs` folder.

## Pings are blocked

If SENTINEL reports that Windows blocked a ping, the request never left the computer. Windows' own `ping` shows "General failure" in the same situation. The usual cause is a VPN whose kill switch or local-network setting blocks traffic outside the tunnel. A firewall rule can do the same.

Throughput monitoring and the neighbour cache keep working. Latency stays empty and scans fail with this message, rather than showing packet loss or an empty network.

## Round-trip times

Windows reports ICMP times in whole milliseconds. SENTINEL measures around the call instead, which shows fractions but includes the time Windows needs to wake the thread. Expect a small constant overhead.

## Packet capture

Live capture is not implemented yet; opening capture files is and needs no driver. It will need [Npcap](https://npcap.com). Settings shows whether it is installed. SENTINEL never installs a driver.
