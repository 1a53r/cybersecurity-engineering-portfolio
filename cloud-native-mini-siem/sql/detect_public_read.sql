-- Public-storage configuration followed by observed anonymous read.
-- Suppress a match if a successful private configuration intervened.
WITH matches AS (
    SELECT
        a.tenant,a.event_id AS anchor_id,a.time_us AS anchor_time,
        a.target AS entity,b.event_id AS companion_id,b.time_us AS companion_time,
        ROW_NUMBER() OVER (PARTITION BY a.tenant,a.event_id ORDER BY b.time_us,b.event_id) rn
    FROM events a
    JOIN events b ON
        a.tenant=b.tenant AND a.target=b.target
        AND b.event_type='OBJECT_READ' AND b.outcome='success' AND b.actor='anonymous'
        AND b.time_us>a.time_us AND b.time_us<=a.time_us+900000000
    WHERE a.event_type='STORAGE_ACCESS' AND a.state='public' AND a.outcome='success'
      AND NOT EXISTS (
          SELECT 1 FROM events r
          WHERE r.tenant=a.tenant AND r.target=a.target
            AND r.event_type='STORAGE_ACCESS' AND r.state='private' AND r.outcome='success'
            AND r.time_us>=a.time_us AND r.time_us<=b.time_us
      )
)
SELECT 'SQL-002' AS rule_id,'high' AS severity,tenant,entity,
       'control' AS anchor_source,anchor_id,anchor_time,
       'storage' AS companion_source,companion_id,companion_time,
       'Public storage configuration followed by observed anonymous read' AS description
FROM matches WHERE rn=1;
