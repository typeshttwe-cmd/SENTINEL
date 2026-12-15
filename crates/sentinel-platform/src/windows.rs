#![allow(non_upper_case_globals)] // Win32 constants used as match patterns.

use std::{
    ffi::c_void,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::{Duration, Instant},
};

use sentinel_core::*;
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS,
            GetLastError, HANDLE, WIN32_ERROR,
        },
        NetworkManagement::{IpHelper::*, Ndis::*},
        Networking::WinSock::*,
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::{PSTR, PWSTR},
};

fn win_error(operation: &str, code: WIN32_ERROR) -> Error {
    let detail = windows::core::Error::from(code.to_hresult()).message();
    if code == ERROR_ACCESS_DENIED {
        Error::PermissionDenied {
            operation: operation.into(),
            detail,
        }
    } else {
        Error::os(operation, format!("{detail} (code {})", code.0))
    }
}

/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn wide(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { String::from_utf16_lossy(p.as_wide()) }
}

/// # Safety
/// `p` must be null or point to a NUL-terminated string.
unsafe fn ansi(p: PSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { String::from_utf8_lossy(p.as_bytes()).into_owned() }
}

/// # Safety
/// `a` must hold a null pointer or a valid socket address of the stated length.
unsafe fn socket_ip(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if a.lpSockaddr.is_null() {
        return None;
    }
    let len = usize::try_from(a.iSockaddrLength).ok()?;
    // SAFETY: the pointer is valid per the caller, and each cast is only made
    // after checking the family and that the buffer is long enough.
    unsafe {
        match (*a.lpSockaddr).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN>();
                Some(Ipv4Addr::from(s.sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN6>();
                Some(Ipv6Addr::from(s.sin6_addr.u.Byte).into())
            }
            _ => None,
        }
    }
}

pub fn interfaces() -> Result<Vec<Interface>> {
    const OP: &str = "Listing network interfaces";
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    // u64 elements keep the buffer aligned for the structures written into it.
    let mut buf: Vec<u64> = vec![0; 2048];
    for _ in 0..5 {
        let mut size = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `head` points to `size` writable, aligned bytes.
        let code = WIN32_ERROR(unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(head), &mut size)
        });
        match code {
            ERROR_SUCCESS => {
                // SAFETY: on success the buffer holds a valid linked list whose
                // pointers stay inside `buf`, which outlives this call.
                return Ok(unsafe { collect_adapters(head) });
            }
            // Adapters may appear between calls, so retry with the new size.
            ERROR_BUFFER_OVERFLOW => buf.resize(size as usize / 8 + 512, 0),
            ERROR_NO_DATA => return Ok(vec![]),
            other => return Err(win_error(OP, other)),
        }
    }
    Err(Error::os(OP, "the adapter list kept changing"))
}

/// # Safety
/// `node` must be the head of a valid list from `GetAdaptersAddresses`.
unsafe fn collect_adapters(mut node: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Interface> {
    let mut out = vec![];
    // SAFETY: every pointer followed is null-checked and part of the valid list.
    unsafe {
        while let Some(a) = node.as_ref() {
            node = a.Next;
            let v4_index = a.Anonymous1.Anonymous.IfIndex;
            let index = if v4_index != 0 {
                v4_index
            } else {
                a.Ipv6IfIndex
            };

            let mut addresses = vec![];
            let mut u = a.FirstUnicastAddress;
            while let Some(x) = u.as_ref() {
                if let Some(ip) = socket_ip(&x.Address) {
                    addresses.push(InterfaceAddress {
                        ip,
                        prefix: x.OnLinkPrefixLength,
                    });
                }
                u = x.Next;
            }
            let mut gateways = vec![];
            let mut g = a.FirstGatewayAddress;
            while let Some(x) = g.as_ref() {
                gateways.extend(socket_ip(&x.Address));
                g = x.Next;
            }
            let mut dns_servers = vec![];
            let mut d = a.FirstDnsServerAddress;
            while let Some(x) = d.as_ref() {
                dns_servers.extend(socket_ip(&x.Address));
                d = x.Next;
            }

            let speed = |v: u64| (v != 0 && v != u64::MAX).then_some(v);
            let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
            out.push(Interface {
                id: ansi(a.AdapterName),
                index,
                name: wide(a.FriendlyName),
                description: wide(a.Description),
                kind: match a.IfType {
                    IF_TYPE_ETHERNET_CSMACD => InterfaceKind::Ethernet,
                    IF_TYPE_IEEE80211 => InterfaceKind::Wifi,
                    IF_TYPE_SOFTWARE_LOOPBACK => InterfaceKind::Loopback,
                    IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL | IF_TYPE_PPP => InterfaceKind::Tunnel,
                    IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => InterfaceKind::Cellular,
                    _ => InterfaceKind::Other,
                },
                // Bit 0 of the flags is HardwareInterface.
                hardware: if_row(index)
                    .ok()
                    .map(|r| r.InterfaceAndOperStatusFlags._bitfield & 1 == 1),
                state: match a.OperStatus {
                    IfOperStatusUp => OperState::Up,
                    IfOperStatusUnknown | IfOperStatusTesting => OperState::Unknown,
                    _ => OperState::Down,
                },
                mac: MacAddr::from_slice(&a.PhysicalAddress[..mac_len]).filter(|m| !m.is_zero()),
                mtu: (a.Mtu != u32::MAX).then_some(a.Mtu),
                rx_link_bps: speed(a.ReceiveLinkSpeed),
                tx_link_bps: speed(a.TransmitLinkSpeed),
                addresses,
                gateways,
                dns_servers,
            });
        }
    }
    out
}

fn if_row(index: u32) -> Result<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: `row` is a valid, writable structure identified by its index.
    let code = unsafe { GetIfEntry2(&mut row) };
    if code == ERROR_SUCCESS {
        Ok(row)
    } else {
        Err(win_error("Reading interface counters", code))
    }
}

pub fn counters(interface: &Interface) -> Result<InterfaceCounters> {
    let r = if_row(interface.index)?;
    Ok(InterfaceCounters {
        rx_bytes: r.InOctets,
        tx_bytes: r.OutOctets,
        rx_packets: r.InUcastPkts.saturating_add(r.InNUcastPkts),
        tx_packets: r.OutUcastPkts.saturating_add(r.OutNUcastPkts),
        rx_errors: r.InErrors,
        tx_errors: r.OutErrors,
        rx_dropped: r.InDiscards,
        tx_dropped: r.OutDiscards,
    })
}

pub fn neighbors() -> Result<Vec<Neighbor>> {
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer; the OS allocates the result.
    let code = unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) };
    if code != ERROR_SUCCESS {
        return Err(win_error("Reading the neighbour cache", code));
    }
    let mut out = vec![];
    // SAFETY: on success `table` is non-null and followed by `NumEntries`
    // contiguous rows. It is freed exactly once, after the last use.
    unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_IPNET_ROW2>();
        for r in std::slice::from_raw_parts(first, (*table).NumEntries as usize) {
            let ip: IpAddr = match r.Address.si_family {
                AF_INET => Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
                AF_INET6 => Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte).into(),
                _ => continue,
            };
            let len = (r.PhysicalAddressLength as usize).min(r.PhysicalAddress.len());
            let Some(mac) = MacAddr::from_slice(&r.PhysicalAddress[..len]) else {
                continue;
            };
            let state = match r.State {
                NlnsReachable => NeighborState::Reachable,
                NlnsStale | NlnsDelay | NlnsProbe => NeighborState::Stale,
                NlnsPermanent => NeighborState::Permanent,
                _ => continue,
            };
            out.push(Neighbor {
                ip,
                mac,
                interface_index: r.InterfaceIndex,
                state,
            });
        }
        FreeMibTable(table.cast::<c_void>());
    }
    Ok(out)
}

struct IcmpHandle(HANDLE);

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from IcmpCreateFile and is closed once.
        let _ = unsafe { IcmpCloseHandle(self.0) };
    }
}

pub fn ping(target: Ipv4Addr, source: Option<Ipv4Addr>, timeout: Duration) -> Result<PingOutcome> {
    const OP: &str = "Sending an ICMP echo request";
    // Room for one reply, its data, and the 8 + 16 bytes the API documents
    // for an ICMP error and an IO_STATUS_BLOCK.
    const REPLY_WORDS: usize = 24;
    const _: () = assert!(REPLY_WORDS * 8 >= size_of::<ICMP_ECHO_REPLY>() + 32 + 8 + 16);

    let payload = *b"SENTINEL echo request payload 32";
    // SAFETY: no preconditions; the handle is owned by the guard.
    let handle = unsafe { IcmpCreateFile() }
        .map(IcmpHandle)
        .map_err(|e| Error::os(OP, e.message()))?;
    let mut reply = [0u64; REPLY_WORDS];
    let word = |ip: Ipv4Addr| u32::from_ne_bytes(ip.octets());
    let millis = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1);

    let start = Instant::now();
    // SAFETY: request and reply buffers are valid for the sizes passed, the
    // reply buffer is 8-byte aligned, and a null event makes the call block
    // until it no longer uses them.
    let count = unsafe {
        IcmpSendEcho2Ex(
            handle.0,
            None,
            None,
            None,
            source.map_or(0, word),
            word(target),
            payload.as_ptr().cast(),
            payload.len() as u16,
            None,
            reply.as_mut_ptr().cast(),
            size_of_val(&reply) as u32,
            millis,
        )
    };
    let elapsed = start.elapsed();

    let status = if count == 0 {
        // SAFETY: reads the calling thread's last error.
        unsafe { GetLastError() }.0
    } else {
        // SAFETY: a non-zero count means the buffer starts with a valid reply.
        unsafe { (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status }
    };
    let unreachable = |detail: &str| {
        Ok(PingOutcome::Unreachable {
            detail: detail.into(),
        })
    };
    match status {
        IP_SUCCESS => Ok(PingOutcome::Reply {
            rtt_us: u32::try_from(elapsed.as_micros()).unwrap_or(u32::MAX),
        }),
        IP_REQ_TIMED_OUT => Ok(PingOutcome::Timeout),
        IP_DEST_NET_UNREACHABLE => unreachable("network unreachable"),
        IP_DEST_HOST_UNREACHABLE => unreachable("host unreachable"),
        IP_DEST_PROT_UNREACHABLE => unreachable("protocol unreachable"),
        IP_TTL_EXPIRED_TRANSIT => unreachable("time to live expired in transit"),
        IP_BAD_ROUTE | IP_BAD_DESTINATION => unreachable("no route to the target"),
        // Windows' own ping prints "General failure" for this status.
        IP_GENERAL_FAILURE => Err(Error::os(
            OP,
            "Windows blocked it on this computer. A VPN that disallows local network access, or a firewall, is the usual cause",
        )),
        // Other ICMP statuses have no system message.
        code @ 11_000..=11_100 => Err(Error::os(OP, format!("ICMP status {code}"))),
        code => Err(win_error(OP, WIN32_ERROR(code))),
    }
}

fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle is always valid and `token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut info = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: the buffer matches the size passed, and the token is closed once.
    let ok = unsafe {
        let r = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut info).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        r.is_ok()
    };
    ok && info.TokenIsElevated != 0
}

pub fn status() -> PlatformStatus {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let library_found = Path::new(&root).join(r"System32\Npcap\wpcap.dll").exists();
    let guidance = if library_found {
        "Npcap is installed. If it was set up for administrators only, capture will also need elevation."
    } else {
        "Npcap is not installed. Packet capture needs it; every other feature works without it. SENTINEL never installs drivers itself."
    };
    PlatformStatus {
        os: "Windows".into(),
        elevated: is_elevated(),
        capture: CaptureSupport {
            library: "Npcap".into(),
            library_found,
            permitted: None,
            guidance: guidance.into(),
        },
    }
}
