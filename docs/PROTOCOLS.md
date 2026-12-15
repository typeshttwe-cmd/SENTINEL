# Protocols and capture files

## Files

| Format | Support |
| --- | --- |
| PCAP | Version 2, both byte orders, microsecond and nanosecond times |
| PCAPNG | Several sections and interfaces, enhanced and simple packet blocks, time resolution and offset. Other blocks are skipped, including name resolution and decryption secrets |

Compressed files (`.pcap.gz`) must be unpacked first. If a file is damaged or ends early, SENTINEL shows everything before that point and says where it stopped.

Exports are nanosecond PCAP files. One file can hold only one link type, so a mixed selection must be narrowed first. Packets without a time, which simple packet blocks produce, get time zero.

## Protocols

| Layer | Decoded |
| --- | --- |
| Link | Ethernet, VLAN tags, BSD loopback, Linux cooked capture 1 and 2, raw IP |
| Network | ARP, IPv4, IPv6 with extension headers, ICMP, ICMPv6 |
| Transport | TCP, UDP |
| Application | DNS and mDNS, TLS handshake (server name and protocols offered), HTTP/1 requests and responses |

Limits to know about:

- TCP streams are not reassembled. A header split across packets is decoded only as far as the first packet goes.
- The same applies to IP fragments.
- Checksums are not verified.
- TLS content is never decrypted.

A packet is "malformed" when a header contradicts itself or the packet's length. That can also mean that another protocol uses a well-known port.

## Conversations

A conversation is all TCP or UDP traffic between the same two addresses and ports. Side A sent the first packet in the file, which is not always the side that opened the connection. Reused ports are not told apart. SENTINEL tracks the first 100,000 conversations and lists the 500 largest.
