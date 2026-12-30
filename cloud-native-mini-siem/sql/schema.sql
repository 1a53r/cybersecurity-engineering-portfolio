PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS raw_events (
    source TEXT NOT NULL CHECK (source IN ('identity','control','storage','gateway')),
    event_id TEXT NOT NULL,
    time_us INTEGER NOT NULL,
    time_original TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
    PRIMARY KEY (source, event_id)
);

CREATE TABLE IF NOT EXISTS events (
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    time_us INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'ROLE_GRANTED','ROLE_REVOKED','ADMIN_OPERATION','STORAGE_ACCESS','AUDIT_STATE',
        'OBJECT_READ','OBJECT_WRITE','GATEWAY_REQUEST')),
    actor TEXT NOT NULL,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success','denied')),
    client_ip TEXT,
    PRIMARY KEY (source, event_id),
    FOREIGN KEY (source,event_id) REFERENCES raw_events(source,event_id)
);
CREATE INDEX IF NOT EXISTS idx_events_target ON events(tenant,event_type,target,time_us);
CREATE INDEX IF NOT EXISTS idx_events_actor ON events(tenant,event_type,actor,time_us);
