use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use futures::{StreamExt, stream};
use sentinel_core::{PingOutcome, Result, SweepTarget, now_ms};
use tokio_util::sync::CancellationToken;

/// Probes in flight at once. Low enough not to disturb a home router.
const CONCURRENCY: usize = 32;
const TIMEOUT: Duration = Duration::from_millis(800);
/// Give up when this many probes in a row fail locally (not time out).
const MAX_CONSECUTIVE_ERRORS: u32 = 16;

/// Blocking echo function: target, source, timeout.
pub type Pinger =
    Arc<dyn Fn(Ipv4Addr, Option<Ipv4Addr>, Duration) -> Result<PingOutcome> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepHit {
    pub ip: Ipv4Addr,
    pub rtt_us: u32,
    pub at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepProgress {
    pub probed: u32,
    pub total: u32,
    pub replies: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepOutcome {
    pub hits: Vec<SweepHit>,
    pub probed: u32,
    pub total: u32,
    /// Probes that could not be sent. Those addresses were not tested.
    pub errors: u32,
    pub cancelled: bool,
}

/// Sends one echo request to every host of `target`.
///
/// Fails only if probes cannot be sent at all; hosts that stay silent are
/// simply missing from the hits.
pub async fn sweep(
    target: SweepTarget,
    pinger: Pinger,
    cancel: CancellationToken,
    mut on_progress: impl FnMut(SweepProgress),
) -> Result<SweepOutcome> {
    let hosts: Vec<_> = target.hosts().collect();
    let mut out = SweepOutcome {
        hits: vec![],
        probed: 0,
        total: hosts.len() as u32,
        errors: 0,
        cancelled: false,
    };
    let source = target.own_address();
    let mut probes = stream::iter(hosts)
        .map(|ip| {
            let pinger = pinger.clone();
            async move {
                let result =
                    tokio::task::spawn_blocking(move || pinger(ip, Some(source), TIMEOUT)).await;
                (ip, result)
            }
        })
        .buffer_unordered(CONCURRENCY);

    let mut consecutive = 0;
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                out.cancelled = true;
                break;
            }
            next = probes.next() => next,
        };
        let Some((ip, joined)) = next else { break };
        out.probed += 1;
        let result =
            joined.unwrap_or_else(|e| Err(sentinel_core::Error::os("Running an echo request", e)));
        match result {
            Ok(outcome) => {
                consecutive = 0;
                if let PingOutcome::Reply { rtt_us } = outcome {
                    out.hits.push(SweepHit {
                        ip,
                        rtt_us,
                        at: now_ms(),
                    });
                }
            }
            Err(e) => {
                out.errors += 1;
                consecutive += 1;
                if consecutive >= MAX_CONSECUTIVE_ERRORS || out.errors == out.total {
                    return Err(e);
                }
            }
        }
        on_progress(SweepProgress {
            probed: out.probed,
            total: out.total,
            replies: out.hits.len() as u32,
        });
    }
    out.hits.sort_by_key(|h| h.ip);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn target() -> SweepTarget {
        SweepTarget::new(
            "192.168.1.20/24".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn finds_answering_hosts_and_stays_within_the_concurrency_limit() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (a, p) = (active.clone(), peak.clone());
        let pinger: Pinger = Arc::new(move |ip, source, _| {
            assert_eq!(source, Some(Ipv4Addr::new(192, 168, 1, 20)));
            p.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(2));
            a.fetch_sub(1, Ordering::SeqCst);
            Ok(match ip.octets()[3] {
                1 | 50 => PingOutcome::Reply { rtt_us: 500 },
                _ => PingOutcome::Timeout,
            })
        });
        let mut last = None;
        let r = sweep(target(), pinger, CancellationToken::new(), |p| {
            last = Some(p);
        })
        .await
        .unwrap();
        let found: Vec<_> = r.hits.iter().map(|h| h.ip.octets()[3]).collect();
        assert_eq!(found, [1, 50]);
        assert_eq!(
            (r.probed, r.total, r.errors, r.cancelled),
            (253, 253, 0, false)
        );
        assert_eq!(last.unwrap().probed, 253);
        assert!(peak.load(Ordering::SeqCst) <= CONCURRENCY);
    }

    #[tokio::test]
    async fn cancelling_stops_early_and_is_reported() {
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        let pinger: Pinger = Arc::new(|_, _, _| Ok(PingOutcome::Timeout));
        let r = sweep(target(), pinger, cancel, |p| {
            if p.probed == 10 {
                c.cancel();
            }
        })
        .await
        .unwrap();
        assert!(r.cancelled);
        assert_eq!(r.probed, 10);
    }

    #[tokio::test]
    async fn a_local_failure_is_an_error_not_an_empty_network() {
        let pinger: Pinger = Arc::new(|_, _, _| {
            Err(Error::PermissionDenied {
                operation: "ping".into(),
                detail: "no".into(),
            })
        });
        let r = sweep(target(), pinger, CancellationToken::new(), |_| {}).await;
        assert!(matches!(r, Err(Error::PermissionDenied { .. })));
    }

    #[tokio::test]
    async fn isolated_errors_are_counted() {
        let pinger: Pinger = Arc::new(|ip, _, _| {
            if ip.octets()[3] == 7 {
                Err(Error::os("ping", "busy"))
            } else {
                Ok(PingOutcome::Timeout)
            }
        });
        let r = sweep(target(), pinger, CancellationToken::new(), |_| {})
            .await
            .unwrap();
        assert_eq!((r.errors, r.probed), (1, 253));
    }
}
