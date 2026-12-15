-- All timestamps are Unix milliseconds in UTC.

CREATE TABLE application_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE interfaces (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE devices (
    id             INTEGER PRIMARY KEY,
    -- 'mac:<address>', or 'ip:<interface>:<address>' when no MAC was observed.
    identity       TEXT NOT NULL UNIQUE,
    mac            TEXT,
    hostname       TEXT,
    label          TEXT,
    group_name     TEXT,
    notes          TEXT,
    first_seen     INTEGER NOT NULL,
    last_observed  INTEGER NOT NULL,
    -- NULL until the device has been shown to be present.
    last_confirmed INTEGER
);

CREATE TABLE device_addresses (
    device_id      INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface_id   TEXT NOT NULL,
    ip             TEXT NOT NULL,
    first_seen     INTEGER NOT NULL,
    last_observed  INTEGER NOT NULL,
    last_confirmed INTEGER,
    last_method    TEXT NOT NULL,
    last_rtt_us    INTEGER,
    PRIMARY KEY (device_id, interface_id, ip)
) WITHOUT ROWID;
CREATE INDEX device_addresses_by_ip ON device_addresses (interface_id, ip);

CREATE TABLE device_events (
    id        INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    at        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    detail    TEXT NOT NULL
);
CREATE INDEX device_events_by_time ON device_events (at);
CREATE INDEX device_events_by_device ON device_events (device_id, at);

CREATE TABLE monitoring_sessions (
    id          INTEGER PRIMARY KEY,
    started_at  INTEGER NOT NULL,
    ended_at    INTEGER,
    interval_ms INTEGER NOT NULL,
    -- 1 when the application stopped without closing the session.
    interrupted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE interface_metrics (
    interface_id TEXT NOT NULL,
    at           INTEGER NOT NULL,
    interval_ms  INTEGER NOT NULL CHECK (interval_ms > 0),
    rx_bytes     INTEGER NOT NULL,
    tx_bytes     INTEGER NOT NULL,
    rx_packets   INTEGER NOT NULL,
    tx_packets   INTEGER NOT NULL,
    errors       INTEGER NOT NULL,
    dropped      INTEGER NOT NULL,
    PRIMARY KEY (interface_id, at)
) WITHOUT ROWID;
CREATE INDEX interface_metrics_by_time ON interface_metrics (at);

CREATE TABLE latency_samples (
    interface_id TEXT NOT NULL,
    at           INTEGER NOT NULL,
    target       TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('reply', 'timeout', 'unreachable', 'error')),
    rtt_us       INTEGER,
    PRIMARY KEY (interface_id, at)
) WITHOUT ROWID;
CREATE INDEX latency_samples_by_time ON latency_samples (at);
