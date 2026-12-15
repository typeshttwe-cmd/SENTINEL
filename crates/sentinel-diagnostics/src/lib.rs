//! Checks the path to one host chosen by the user: name lookup, ping and a
//! TCP connection.
//!
//! Every step is reported on its own. [`findings`] draws conclusions from them
//! and says no more than the results support.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_core::{PingOutcome, now_ms};
use serde::Serialize;
use tokio::{net::TcpStream, time::timeout};
use ts_rs::TS;

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const PING_TIMEOUT: Duration = Duration::from_secs(1);
const PING_GAP: Duration = Duration::from_millis(200);
const PINGS: u32 = 4;
/// Addresses tried for one name.
const MAX_ADDRESSES: usize = 4;

/// Sends one blocking ping. Injected so tests need no network.
pub type Ping =
    Arc<dyn Fn(Ipv4Addr, Duration) -> Result<PingOutcome, sentinel_core::Error> + Send + Sync>;

/// A host name or address that is safe to pass to the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host(String);

impl Host {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let bare = text
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .unwrap_or(text);
        if bare.parse::<IpAddr>().is_ok() {
            return Ok(Self(bare.to_owned()));
        }
        if text.is_empty() {
            return Err("enter a host name or address".into());
        }
        let allowed = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
        if text.len() > 253 || !text.chars().all(allowed) {
            return Err(format!(
                "'{text}' is not a host name or address; leave out https:// and the path"
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct Lookup {
    pub duration_ms: f64,
    pub addresses: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, TS)]
#[ts(export)]
pub struct PingResult {
    pub address: String,
    /// Requests that left this computer.
    pub sent: u32,
    pub replies: u32,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Why requests could not be sent, or who reported the target unreachable.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[ts(export)]
pub enum ConnectOutcome {
    Open {
        ms: f64,
    },
    /// The target, or a firewall answering for it, rejected the connection.
    Refused,
    Timeout,
    Failed {
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct Connection {
    pub address: String,
    pub result: ConnectOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Tone {
    Good,
    Note,
    Problem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct Finding {
    pub tone: Tone,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct CheckReport {
    pub host: String,
    pub port: Option<u16>,
    #[ts(type = "number")]
    pub at: i64,
    /// Absent when the host was given as an address.
    pub lookup: Option<Lookup>,
    /// Absent when there is no IPv4 address to ping.
    pub ping: Option<PingResult>,
    pub connections: Vec<Connection>,
    pub findings: Vec<Finding>,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

async fn resolve(host: &str) -> (Lookup, Vec<IpAddr>) {
    let start = Instant::now();
    let result = timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0))).await;
    let duration_ms = ms(start.elapsed());
    let mut addresses: Vec<IpAddr> = vec![];
    let error = match result {
        Ok(Ok(found)) => {
            for a in found {
                if !addresses.contains(&a.ip()) {
                    addresses.push(a.ip());
                }
            }
            addresses
                .is_empty()
                .then(|| "the name has no addresses".to_owned())
        }
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("the resolver did not answer in time".into()),
    };
    let lookup = Lookup {
        duration_ms,
        addresses: addresses.iter().map(ToString::to_string).collect(),
        error,
    };
    (lookup, addresses)
}

async fn ping_host(address: Ipv4Addr, ping: Ping) -> PingResult {
    let mut result = PingResult {
        address: address.to_string(),
        ..Default::default()
    };
    let mut times = vec![];
    for n in 0..PINGS {
        if n > 0 {
            tokio::time::sleep(PING_GAP).await;
        }
        let ping = ping.clone();
        let outcome = tokio::task::spawn_blocking(move || ping(address, PING_TIMEOUT)).await;
        match outcome {
            Ok(Ok(PingOutcome::Reply { rtt_us })) => {
                result.sent += 1;
                times.push(f64::from(rtt_us) / 1000.0);
            }
            Ok(Ok(PingOutcome::Timeout)) => result.sent += 1,
            Ok(Ok(PingOutcome::Unreachable { detail })) => {
                result.sent += 1;
                result.detail = Some(detail);
            }
            // It will fail the same way again.
            Ok(Err(e)) => {
                result.detail = Some(e.to_string());
                break;
            }
            Err(e) => {
                result.detail = Some(e.to_string());
                break;
            }
        }
    }
    result.replies = times.len() as u32;
    result.min_ms = times.iter().copied().reduce(f64::min);
    result.max_ms = times.iter().copied().reduce(f64::max);
    result.avg_ms = (!times.is_empty()).then(|| times.iter().sum::<f64>() / times.len() as f64);
    result
}

/// Opens a connection and closes it again without sending data.
async fn connect(address: IpAddr, port: u16) -> Connection {
    let start = Instant::now();
    let target = SocketAddr::new(address, port);
    let result = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(_)) => ConnectOutcome::Open {
            ms: ms(start.elapsed()),
        },
        Ok(Err(e)) => match e.kind() {
            io::ErrorKind::ConnectionRefused => ConnectOutcome::Refused,
            io::ErrorKind::TimedOut => ConnectOutcome::Timeout,
            _ => ConnectOutcome::Failed {
                detail: e.to_string(),
            },
        },
        Err(_) => ConnectOutcome::Timeout,
    };
    Connection {
        address: address.to_string(),
        result,
    }
}

pub async fn check(host: Host, port: Option<u16>, ping: Ping) -> CheckReport {
    let host = host.0;
    let at = now_ms();
    let (lookup, mut addresses) = match host.parse::<IpAddr>() {
        Ok(ip) => (None, vec![ip]),
        Err(_) => {
            let (lookup, addresses) = resolve(&host).await;
            (Some(lookup), addresses)
        }
    };
    let v4 = addresses.iter().find_map(|a| match a {
        IpAddr::V4(a) => Some(*a),
        IpAddr::V6(_) => None,
    });
    addresses.truncate(MAX_ADDRESSES);
    let (ping, connections) = futures::join!(
        async {
            match v4 {
                Some(a) => Some(ping_host(a, ping).await),
                None => None,
            }
        },
        async {
            match port {
                Some(p) => {
                    futures::future::join_all(addresses.iter().map(|a| connect(*a, p))).await
                }
                None => vec![],
            }
        }
    );
    let mut report = CheckReport {
        host,
        port,
        at,
        lookup,
        ping,
        connections,
        findings: vec![],
    };
    report.findings = findings(&report);
    report
}

/// Plain-language conclusions, most important first.
fn findings(r: &CheckReport) -> Vec<Finding> {
    let mut list = vec![];
    let mut say = |tone, text: String| list.push(Finding { tone, text });
    if let Some(Lookup { error: Some(e), .. }) = &r.lookup {
        say(
            Tone::Problem,
            format!(
                "The name could not be resolved: {e}. Check the spelling first, then try another name. If no name works, the problem is the DNS server or the connection to it."
            ),
        );
        return list;
    }
    let replies = r.ping.as_ref().map_or(0, |p| p.replies);
    let sent = r.ping.as_ref().map_or(0, |p| p.sent);
    let has = |f: fn(&ConnectOutcome) -> bool| r.connections.iter().any(|c| f(&c.result));
    let open = has(|o| matches!(o, ConnectOutcome::Open { .. }));
    let refused = has(|o| matches!(o, ConnectOutcome::Refused));
    let timed_out = has(|o| matches!(o, ConnectOutcome::Timeout));

    if let Some(port) = r.port {
        if open {
            say(Tone::Good, format!("Port {port} accepts connections."));
            if r.connections
                .iter()
                .any(|c| !matches!(c.result, ConnectOutcome::Open { .. }))
            {
                say(
                    Tone::Note,
                    "Not every address of this host accepted a connection. Programs that try the others first may start slowly.".into(),
                );
            }
        } else if refused {
            say(
                Tone::Problem,
                format!(
                    "Port {port} refuses connections. The path works, but no service listens there or a firewall rejects it."
                ),
            );
        } else if timed_out && replies > 0 {
            say(
                Tone::Problem,
                format!(
                    "The host answers ping, but port {port} does not answer. A firewall that drops the connection is the usual cause."
                ),
            );
        } else if timed_out {
            say(
                Tone::Problem,
                format!(
                    "Port {port} did not answer. The host may be off, unreachable or behind a firewall; this check cannot tell which."
                ),
            );
        } else {
            say(
                Tone::Problem,
                format!(
                    "No connection to port {port} could be attempted successfully. The details below show why."
                ),
            );
        }
    }

    if let Some(p) = &r.ping {
        if sent == 0 {
            let why = p.detail.as_deref().unwrap_or("unknown error");
            say(Tone::Note, format!("Ping could not be sent. {why}."));
        } else if replies == sent {
            if r.port.is_none() {
                say(Tone::Good, "The host answers ping.".into());
            }
        } else if replies > 0 {
            say(
                Tone::Note,
                format!(
                    "{replies} of {sent} pings were answered. So few pings do not prove a fault; repeat the check or watch it for longer."
                ),
            );
        } else if open || refused {
            say(
                Tone::Note,
                "The host does not answer ping. Many hosts ignore it on purpose, so this is not a fault.".into(),
            );
        } else if r.port.is_none() {
            say(
                Tone::Problem,
                "The host does not answer ping. It may be off or may ignore ping. Checking a port it should offer tells more.".into(),
            );
        }
    } else if r.port.is_none() {
        say(
            Tone::Note,
            "This host has only IPv6 addresses, which SENTINEL cannot ping yet. Enter a port to test the connection.".into(),
        );
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pings(
        f: impl Fn() -> Result<PingOutcome, sentinel_core::Error> + Send + Sync + 'static,
    ) -> Ping {
        Arc::new(move |_, _| f())
    }
    fn silent() -> Ping {
        pings(|| Ok(PingOutcome::Timeout))
    }
    fn says(r: &CheckReport, text: &str) -> bool {
        r.findings.iter().any(|f| f.text.contains(text))
    }

    #[test]
    fn host_input_is_validated() {
        for good in [
            "example.com",
            " 10.0.0.1 ",
            "fe80::1",
            "[::1]",
            "my_host-2",
            "münchen.example",
        ] {
            assert!(Host::parse(good).is_ok(), "{good}");
        }
        assert_eq!(Host::parse("[::1]").unwrap().0, "::1");
        for bad in [
            "",
            "https://example.com",
            "a b",
            "host:80",
            "x/y",
            &"a".repeat(254),
        ] {
            assert!(Host::parse(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn open_port_and_silent_ping_is_not_a_fault() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let host = Host::parse("127.0.0.1").unwrap();
        let r = check(host, Some(port), silent()).await;
        assert!(r.lookup.is_none());
        assert!(matches!(
            r.connections[0].result,
            ConnectOutcome::Open { .. }
        ));
        assert_eq!(r.ping.as_ref().unwrap().sent, PINGS);
        assert_eq!(r.findings[0].tone, Tone::Good);
        assert!(says(&r, "not a fault"));
        assert!(r.findings.iter().all(|f| f.tone != Tone::Problem));
    }

    #[tokio::test]
    async fn a_name_is_resolved_and_pinged() {
        let reply = pings(|| Ok(PingOutcome::Reply { rtt_us: 1500 }));
        let r = check(Host::parse("localhost").unwrap(), None, reply).await;
        let lookup = r.lookup.as_ref().unwrap();
        assert!(
            lookup
                .addresses
                .iter()
                .any(|a| a == "127.0.0.1" || a == "::1")
        );
        if let Some(p) = &r.ping {
            assert_eq!((p.replies, p.avg_ms), (PINGS, Some(1.5)));
            assert!(says(&r, "answers ping"));
        }
    }

    #[tokio::test]
    async fn unsendable_pings_are_not_counted_as_loss() {
        let broken = pings(|| Err(sentinel_core::Error::os("Ping", "blocked")));
        let r = check(Host::parse("127.0.0.1").unwrap(), None, broken).await;
        assert_eq!(r.ping.as_ref().unwrap().sent, 0);
        assert!(says(&r, "could not be sent"));
        assert!(!says(&r, "does not answer"));
    }

    fn report(result: ConnectOutcome, replies: u32) -> CheckReport {
        let mut r = CheckReport {
            host: "h".into(),
            port: Some(80),
            at: 0,
            lookup: None,
            ping: Some(PingResult {
                sent: 4,
                replies,
                ..Default::default()
            }),
            connections: vec![Connection {
                address: "10.0.0.1".into(),
                result,
            }],
            findings: vec![],
        };
        r.findings = findings(&r);
        r
    }

    #[test]
    fn conclusions_follow_from_the_evidence() {
        assert!(says(&report(ConnectOutcome::Refused, 0), "The path works"));
        assert!(says(
            &report(ConnectOutcome::Timeout, 4),
            "firewall that drops"
        ));
        assert!(says(
            &report(ConnectOutcome::Timeout, 0),
            "cannot tell which"
        ));
        let mut r = report(ConnectOutcome::Timeout, 0);
        r.lookup = Some(Lookup {
            duration_ms: 1.0,
            addresses: vec![],
            error: Some("no such host".into()),
        });
        r.findings = findings(&r);
        assert!(r.findings.len() == 1 && says(&r, "could not be resolved"));
    }
}
