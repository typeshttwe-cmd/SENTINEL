use std::collections::HashMap;

use sentinel_core::{DiscoveryMethod, Observation};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqliteConnection};
use ts_rs::TS;

use crate::{Result, Storage, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, FromRow, TS)]
#[ts(export)]
pub struct DeviceAddress {
    #[serde(skip)]
    #[ts(skip)]
    device_id: i64,
    pub interface_id: String,
    pub ip: String,
    #[ts(type = "number")]
    pub first_seen: i64,
    #[ts(type = "number")]
    pub last_observed: i64,
    #[ts(type = "number | null")]
    pub last_confirmed: Option<i64>,
    #[ts(as = "DiscoveryMethod")]
    pub last_method: String,
    pub last_rtt_us: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct Device {
    #[ts(type = "number")]
    pub id: i64,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub label: Option<String>,
    pub group_name: Option<String>,
    pub notes: Option<String>,
    #[ts(type = "number")]
    pub first_seen: i64,
    /// Last time any evidence was seen, including stale cache entries.
    #[ts(type = "number")]
    pub last_observed: i64,
    /// Last time the device was shown to be present.
    #[ts(type = "number | null")]
    pub last_confirmed: Option<i64>,
    pub addresses: Vec<DeviceAddress>,
}

#[derive(FromRow)]
struct DeviceRow {
    id: i64,
    mac: Option<String>,
    hostname: Option<String>,
    label: Option<String>,
    group_name: Option<String>,
    notes: Option<String>,
    first_seen: i64,
    last_observed: i64,
    last_confirmed: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum DeviceEventKind {
    NewDevice,
    /// A known device appeared with another address.
    NewAddress,
    /// An IPv4 address is now used by different hardware. Normal after a DHCP
    /// lease ends, but also what address spoofing looks like.
    AddressMoved,
}

impl DeviceEventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::NewDevice => "new_device",
            Self::NewAddress => "new_address",
            Self::AddressMoved => "address_moved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, FromRow, TS)]
#[ts(export)]
pub struct DeviceEvent {
    #[ts(type = "number")]
    pub id: i64,
    #[ts(type = "number")]
    pub device_id: i64,
    #[ts(type = "number")]
    pub at: i64,
    #[ts(as = "DeviceEventKind")]
    pub kind: String,
    pub detail: String,
}

/// User-editable device fields. Blank text clears a field.
#[derive(Debug, Clone, Default, Deserialize, TS)]
#[ts(export)]
pub struct DeviceEdit {
    pub label: String,
    pub group_name: String,
    pub notes: String,
}

impl Storage {
    /// Merges observations into the inventory. Returns how many devices are new.
    pub async fn record_observations(&self, list: &[Observation]) -> Result<u32> {
        // Take the write lock up front: this reads before it writes.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut created = 0;
        for o in list {
            created += u32::from(record(&mut tx, o).await?);
        }
        tx.commit().await?;
        Ok(created)
    }

    pub async fn devices(&self) -> Result<Vec<Device>> {
        let mut tx = self.pool.begin().await?;
        let rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT id, mac, hostname, label, group_name, notes, first_seen, last_observed,
                    last_confirmed
             FROM devices ORDER BY id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let addresses: Vec<DeviceAddress> =
            sqlx::query_as("SELECT * FROM device_addresses ORDER BY last_observed DESC, ip")
                .fetch_all(&mut *tx)
                .await?;
        let mut by_device: HashMap<i64, Vec<DeviceAddress>> = HashMap::new();
        for a in addresses {
            by_device.entry(a.device_id).or_default().push(a);
        }
        Ok(rows
            .into_iter()
            .map(|r| Device {
                addresses: by_device.remove(&r.id).unwrap_or_default(),
                id: r.id,
                mac: r.mac,
                hostname: r.hostname,
                label: r.label,
                group_name: r.group_name,
                notes: r.notes,
                first_seen: r.first_seen,
                last_observed: r.last_observed,
                last_confirmed: r.last_confirmed,
            })
            .collect())
    }

    pub async fn edit_device(&self, id: i64, edit: &DeviceEdit) -> Result<()> {
        let clean = |s: &str, max: usize| {
            let s = s.trim();
            if s.chars().count() > max {
                return Err(StorageError::Invalid(format!(
                    "text is limited to {max} characters"
                )));
            }
            Ok((!s.is_empty()).then(|| s.to_owned()))
        };
        let changed =
            sqlx::query("UPDATE devices SET label = ?, group_name = ?, notes = ? WHERE id = ?")
                .bind(clean(&edit.label, 80)?)
                .bind(clean(&edit.group_name, 80)?)
                .bind(clean(&edit.notes, 2000)?)
                .bind(id)
                .execute(&self.pool)
                .await?
                .rows_affected();
        if changed == 0 {
            return Err(StorageError::Invalid("this device no longer exists".into()));
        }
        Ok(())
    }

    /// Removes a device with its addresses and events.
    pub async fn forget_device(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM devices WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Newest events first, for one device or for all.
    pub async fn device_events(&self, device: Option<i64>, limit: u32) -> Result<Vec<DeviceEvent>> {
        Ok(sqlx::query_as(
            "SELECT id, device_id, at, kind, detail FROM device_events
             WHERE ?1 IS NULL OR device_id = ?1 ORDER BY at DESC, id DESC LIMIT ?2",
        )
        .bind(device)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }
}

async fn record(db: &mut SqliteConnection, o: &Observation) -> Result<bool> {
    let ip = o.ip.to_string();
    let mac = o.mac.map(|m| m.to_string());
    let ip_identity = format!("ip:{}:{ip}", o.interface_id);
    let identity = mac
        .as_ref()
        .map_or_else(|| ip_identity.clone(), |m| format!("mac:{m}"));
    let confirmed_at = o.confirmed.then_some(o.observed_at);

    let mut id = find(db, &identity).await?;
    if id.is_none() && mac.is_some() {
        // The address was known without hardware information; complete it.
        id = find(db, &ip_identity).await?;
        if let Some(id) = id {
            sqlx::query("UPDATE devices SET identity = ?, mac = ? WHERE id = ?")
                .bind(&identity)
                .bind(&mac)
                .bind(id)
                .execute(&mut *db)
                .await?;
        }
    }
    let created = id.is_none();
    let id = match id {
        Some(id) => id,
        None => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO devices (identity, mac, first_seen, last_observed)
                 VALUES (?1, ?2, ?3, ?3) RETURNING id",
            )
            .bind(&identity)
            .bind(&mac)
            .bind(o.observed_at)
            .fetch_one(&mut *db)
            .await?;
            event(db, id, o.observed_at, DeviceEventKind::NewDevice, &ip).await?;
            id
        }
    };

    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_addresses
                        WHERE device_id = ? AND interface_id = ? AND ip = ?)",
    )
    .bind(id)
    .bind(&o.interface_id)
    .bind(&ip)
    .fetch_one(&mut *db)
    .await?;
    if !known && !created {
        event(db, id, o.observed_at, DeviceEventKind::NewAddress, &ip).await?;
    }
    if o.confirmed && o.ip.is_ipv4() {
        detect_move(db, id, o, &ip).await?;
    }

    sqlx::query(
        "INSERT INTO device_addresses (device_id, interface_id, ip, first_seen, last_observed,
                                       last_confirmed, last_method, last_rtt_us)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)
         ON CONFLICT DO UPDATE SET
            last_observed = MAX(last_observed, ?4),
            last_confirmed = COALESCE(?5, last_confirmed),
            last_method = ?6,
            last_rtt_us = COALESCE(?7, last_rtt_us)",
    )
    .bind(id)
    .bind(&o.interface_id)
    .bind(&ip)
    .bind(o.observed_at)
    .bind(confirmed_at)
    .bind(o.method.as_str())
    .bind(o.rtt_us)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "UPDATE devices SET last_observed = MAX(last_observed, ?1),
                            last_confirmed = COALESCE(?2, last_confirmed),
                            hostname = COALESCE(?3, hostname)
         WHERE id = ?4",
    )
    .bind(o.observed_at)
    .bind(confirmed_at)
    .bind(&o.hostname)
    .bind(id)
    .execute(&mut *db)
    .await?;
    Ok(created)
}

/// Records an event when the most recent confirmed user of an address was a
/// device with a different MAC address.
async fn detect_move(db: &mut SqliteConnection, id: i64, o: &Observation, ip: &str) -> Result<()> {
    let Some(mac) = o.mac else { return Ok(()) };
    let previous: Option<(i64, String)> = sqlx::query_as(
        "SELECT d.id, d.mac FROM device_addresses a JOIN devices d ON d.id = a.device_id
         WHERE a.interface_id = ? AND a.ip = ? AND a.last_confirmed IS NOT NULL
               AND d.mac IS NOT NULL
         ORDER BY a.last_confirmed DESC, d.id = ? DESC LIMIT 1",
    )
    .bind(&o.interface_id)
    .bind(ip)
    .bind(id)
    .fetch_optional(&mut *db)
    .await?;
    if let Some((other, old)) = previous
        && other != id
    {
        let detail = format!("{ip} moved from {old} to {mac}");
        event(
            db,
            id,
            o.observed_at,
            DeviceEventKind::AddressMoved,
            &detail,
        )
        .await?;
    }
    Ok(())
}

async fn find(db: &mut SqliteConnection, identity: &str) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM devices WHERE identity = ?")
            .bind(identity)
            .fetch_optional(db)
            .await?,
    )
}

async fn event(
    db: &mut SqliteConnection,
    device: i64,
    at: i64,
    kind: DeviceEventKind,
    detail: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO device_events (device_id, at, kind, detail) VALUES (?, ?, ?, ?)")
        .bind(device)
        .bind(at)
        .bind(kind.as_str())
        .bind(detail)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::MacAddr;

    fn seen(ip: &str, mac: Option<u8>, confirmed: bool, at: i64) -> Observation {
        Observation {
            interface_id: "eth0".into(),
            ip: ip.parse().unwrap(),
            mac: mac.map(|m| MacAddr([0, 0, 0, 0, 0, m])),
            method: DiscoveryMethod::NeighborCache,
            confirmed,
            observed_at: at,
            rtt_us: None,
            hostname: None,
        }
    }

    async fn kinds(s: &Storage) -> Vec<String> {
        let mut e = s.device_events(None, 50).await.unwrap();
        e.reverse();
        e.into_iter().map(|e| e.kind).collect()
    }

    #[tokio::test]
    async fn stale_evidence_never_counts_as_presence() {
        let (_d, s) = crate::test_storage().await;
        s.record_observations(&[seen("10.0.0.5", Some(5), false, 100)])
            .await
            .unwrap();
        assert_eq!(s.devices().await.unwrap()[0].last_confirmed, None);
        s.record_observations(&[seen("10.0.0.5", Some(5), true, 200)])
            .await
            .unwrap();
        s.record_observations(&[seen("10.0.0.5", Some(5), false, 300)])
            .await
            .unwrap();
        let d = &s.devices().await.unwrap()[0];
        assert_eq!((d.first_seen, d.last_observed), (100, 300));
        assert_eq!(d.last_confirmed, Some(200));
        assert_eq!(d.addresses.len(), 1);
        s.close().await;
    }

    #[tokio::test]
    async fn one_device_collects_its_addresses() {
        let (_d, s) = crate::test_storage().await;
        let n = s
            .record_observations(&[
                seen("10.0.0.5", Some(5), true, 1),
                seen("fe80::5", Some(5), true, 1),
            ])
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(s.devices().await.unwrap()[0].addresses.len(), 2);
        assert_eq!(kinds(&s).await, ["new_device", "new_address"]);
        s.close().await;
    }

    #[tokio::test]
    async fn address_without_mac_is_completed_later() {
        let (_d, s) = crate::test_storage().await;
        s.record_observations(&[seen("10.0.0.5", None, true, 1)])
            .await
            .unwrap();
        let n = s
            .record_observations(&[seen("10.0.0.5", Some(5), true, 2)])
            .await
            .unwrap();
        let list = s.devices().await.unwrap();
        assert_eq!((n, list.len()), (0, 1));
        assert_eq!(list[0].mac.as_deref(), Some("00:00:00:00:00:05"));
        s.close().await;
    }

    #[tokio::test]
    async fn address_changing_hardware_is_reported_once() {
        let (_d, s) = crate::test_storage().await;
        for (mac, confirmed, at) in [(5, true, 1), (6, false, 2), (6, true, 3), (6, true, 4)] {
            s.record_observations(&[seen("10.0.0.5", Some(mac), confirmed, at)])
                .await
                .unwrap();
        }
        assert_eq!(
            kinds(&s).await,
            ["new_device", "new_device", "address_moved"]
        );
        s.close().await;
    }

    #[tokio::test]
    async fn user_edits_survive_new_observations_and_forget_cascades() {
        let (_d, s) = crate::test_storage().await;
        let o = seen("10.0.0.5", Some(5), true, 1);
        s.record_observations(std::slice::from_ref(&o))
            .await
            .unwrap();
        let id = s.devices().await.unwrap()[0].id;
        let edit = DeviceEdit {
            label: " Printer ".into(),
            ..Default::default()
        };
        s.edit_device(id, &edit).await.unwrap();
        s.record_observations(&[o]).await.unwrap();
        let d = &s.devices().await.unwrap()[0];
        assert_eq!((d.label.as_deref(), &d.notes), (Some("Printer"), &None));
        s.forget_device(id).await.unwrap();
        assert!(s.devices().await.unwrap().is_empty());
        assert!(kinds(&s).await.is_empty());
        assert!(s.edit_device(id, &edit).await.is_err());
        s.close().await;
    }
}
