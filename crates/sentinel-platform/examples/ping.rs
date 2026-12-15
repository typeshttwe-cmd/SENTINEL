//! Sends one echo request, with and without a fixed source address.
//!
//! `cargo run -p sentinel-platform --example ping -- <target> [source]`

use std::{net::Ipv4Addr, time::Duration};

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<Ipv4Addr>());
    let (Some(Ok(target)), source) = (args.next(), args.next().and_then(Result::ok)) else {
        eprintln!("usage: ping <target> [source]");
        return;
    };
    for source in [None, source] {
        println!(
            "{source:?}: {:?}",
            sentinel_platform::ping(target, source, Duration::from_secs(1))
        );
    }
}
