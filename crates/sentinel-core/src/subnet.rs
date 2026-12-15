//! Rules for which networks SENTINEL is willing to sweep.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

/// Largest number of addresses a single sweep may probe (a /22).
pub const MAX_SWEEP_HOSTS: u32 = 1022;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SweepTargetError {
    #[error("only private local networks can be scanned")]
    NotPrivate,
    #[error("this network has more than {MAX_SWEEP_HOSTS} addresses; choose a /22 or smaller")]
    TooLarge,
    #[error("the network is not directly attached to the selected interface")]
    NotOnLink,
    #[error("this network has no other addresses to scan")]
    Empty,
}

/// A subnet that has passed every safety rule. It can only be built through
/// [`SweepTarget::new`], so an unchecked network cannot reach the sweeper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepTarget {
    net: Ipv4Net,
    own: Ipv4Addr,
}

impl SweepTarget {
    /// `attached` is the interface's own address with its on-link prefix.
    /// `requested` must be that network or a smaller part of it.
    pub fn new(attached: Ipv4Net, requested: Ipv4Net) -> Result<Self, SweepTargetError> {
        let requested = requested.trunc();
        if !attached.trunc().contains(&requested) {
            return Err(SweepTargetError::NotOnLink);
        }
        let private = |ip: Ipv4Addr| ip.is_private() || ip.is_link_local();
        if !private(requested.network()) || !private(requested.broadcast()) {
            return Err(SweepTargetError::NotPrivate);
        }
        if requested.prefix_len() < 22 {
            return Err(SweepTargetError::TooLarge);
        }
        let target = Self {
            net: requested,
            own: attached.addr(),
        };
        if target.hosts().next().is_none() {
            return Err(SweepTargetError::Empty);
        }
        Ok(target)
    }

    pub fn network(&self) -> Ipv4Net {
        self.net
    }

    /// This computer's address on the network, used as the probe source.
    pub fn own_address(&self) -> Ipv4Addr {
        self.own
    }

    /// Every host address except this computer's own.
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let own = self.own;
        self.net.hosts().filter(move |ip| *ip != own)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(attached: &str, req: &str) -> Result<SweepTarget, SweepTargetError> {
        SweepTarget::new(attached.parse().unwrap(), req.parse().unwrap())
    }

    #[test]
    fn home_network_excludes_self_network_and_broadcast() {
        let s = t("192.168.1.20/24", "192.168.1.0/24").unwrap();
        let hosts: Vec<_> = s.hosts().collect();
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 20)));
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 255)));
    }

    #[test]
    fn refuses_public_large_remote_and_empty() {
        assert_eq!(
            t("8.8.8.8/24", "8.8.8.0/24"),
            Err(SweepTargetError::NotPrivate)
        );
        assert_eq!(
            t("10.0.0.5/8", "10.0.0.0/8"),
            Err(SweepTargetError::TooLarge)
        );
        assert_eq!(
            t("192.168.1.2/24", "192.168.2.0/24"),
            Err(SweepTargetError::NotOnLink)
        );
        assert_eq!(
            t("10.2.0.2/32", "10.2.0.2/32"),
            Err(SweepTargetError::Empty)
        );
    }

    #[test]
    fn large_network_can_be_scanned_in_parts() {
        let s = t("10.0.0.5/8", "10.0.0.0/22").unwrap();
        assert_eq!(s.hosts().count() as u32, MAX_SWEEP_HOSTS - 1);
    }

    #[test]
    fn a_network_wider_than_the_attached_one_is_refused() {
        assert_eq!(
            t("192.168.1.2/25", "192.168.1.0/24"),
            Err(SweepTargetError::NotOnLink)
        );
    }
}
