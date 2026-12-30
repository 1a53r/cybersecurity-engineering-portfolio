-- Translate source-specific fields to a single analytics schema.
-- Python has already validated every raw record against the synthetic schema.
INSERT INTO events(source,event_id,time_us,tenant,event_type,actor,target,state,outcome,client_ip)
SELECT
    r.source,r.event_id,r.time_us,
    json_extract(r.payload,'$.tenant'),
    CASE r.source
        WHEN 'identity' THEN CASE json_extract(r.payload,'$.action')
            WHEN 'grant_role' THEN 'ROLE_GRANTED'
            WHEN 'revoke_role' THEN 'ROLE_REVOKED' END
        WHEN 'control' THEN CASE json_extract(r.payload,'$.operation')
            WHEN 'admin_operation' THEN 'ADMIN_OPERATION'
            WHEN 'storage_access' THEN 'STORAGE_ACCESS'
            WHEN 'audit_state' THEN 'AUDIT_STATE' END
        WHEN 'storage' THEN CASE json_extract(r.payload,'$.verb')
            WHEN 'read' THEN 'OBJECT_READ'
            WHEN 'write' THEN 'OBJECT_WRITE' END
        WHEN 'gateway' THEN 'GATEWAY_REQUEST'
    END,
    CASE r.source
        WHEN 'identity' THEN json_extract(r.payload,'$.operator')
        WHEN 'control' THEN json_extract(r.payload,'$.actor')
        WHEN 'storage' THEN json_extract(r.payload,'$.accessor')
        WHEN 'gateway' THEN json_extract(r.payload,'$.principal')
    END,
    CASE r.source
        WHEN 'identity' THEN json_extract(r.payload,'$.subject')
        WHEN 'control' THEN json_extract(r.payload,'$.resource')
        WHEN 'storage' THEN json_extract(r.payload,'$.container')
        WHEN 'gateway' THEN json_extract(r.payload,'$.service')
    END,
    CASE r.source
        WHEN 'identity' THEN json_extract(r.payload,'$.role')
        WHEN 'control' THEN json_extract(r.payload,'$.value')
        ELSE ''
    END,
    CASE r.source
        WHEN 'identity' THEN json_extract(r.payload,'$.result')
        WHEN 'control' THEN json_extract(r.payload,'$.result')
        WHEN 'storage' THEN json_extract(r.payload,'$.outcome')
        WHEN 'gateway' THEN CASE json_extract(r.payload,'$.decision')
            WHEN 'allow' THEN 'success' WHEN 'deny' THEN 'denied' END
    END,
    CASE r.source
        WHEN 'storage' THEN json_extract(r.payload,'$.source_ip')
        WHEN 'gateway' THEN json_extract(r.payload,'$.source_address')
        ELSE NULL
    END
FROM raw_events AS r
WHERE NOT EXISTS (
    SELECT 1 FROM events e WHERE e.source=r.source AND e.event_id=r.event_id
);
