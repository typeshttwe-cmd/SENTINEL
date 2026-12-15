//! Prints what the platform layer sees. Read-only: it sends no traffic.
//!
//! `cargo run -p sentinel-platform --example inspect`

fn main() -> sentinel_core::Result<()> {
    println!("{:#?}\n", sentinel_platform::status());
    for i in sentinel_platform::interfaces()? {
        let c = sentinel_platform::counters(&i)?;
        println!(
            "{} [{}] {:?} {:?} hardware={:?} mtu={:?} link={:?}\n  {:?}\n  gateways={:?}\n  rx={} tx={}",
            i.name,
            i.index,
            i.kind,
            i.state,
            i.hardware,
            i.mtu,
            i.rx_link_bps,
            i.addresses
                .iter()
                .map(|a| format!("{}/{}", a.ip, a.prefix))
                .collect::<Vec<_>>(),
            i.gateways,
            c.rx_bytes,
            c.tx_bytes
        );
    }
    println!("\nneighbours: {}", sentinel_platform::neighbors()?.len());
    Ok(())
}
