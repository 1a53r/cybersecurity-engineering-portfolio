-- One alert per admin-role grant and its earliest observed qualifying use.
-- Same tenant/identity, strict event-time order, inclusive 30-minute window.
WITH matches AS (
    SELECT
        a.tenant,a.event_id AS anchor_id,a.time_us AS anchor_time,
        a.target AS entity,b.event_id AS companion_id,b.time_us AS companion_time,
        ROW_NUMBER() OVER (PARTITION BY a.tenant,a.event_id ORDER BY b.time_us,b.event_id) rn
    FROM events a
    JOIN events b ON
        a.tenant=b.tenant AND a.target=b.actor
        AND b.event_type='ADMIN_OPERATION' AND b.outcome='success'
        AND b.time_us>a.time_us AND b.time_us<=a.time_us+1800000000
    WHERE a.event_type='ROLE_GRANTED' AND a.state='admin' AND a.outcome='success'
      AND NOT EXISTS (
          SELECT 1 FROM events r
          WHERE r.tenant=a.tenant AND r.target=a.target AND r.state=a.state
            AND r.event_type='ROLE_REVOKED' AND r.outcome='success'
            AND r.time_us>=a.time_us AND r.time_us<=b.time_us
      )
)
SELECT 'SQL-001' AS rule_id,'high' AS severity,tenant,entity,
       'identity' AS anchor_source,anchor_id,anchor_time,
       'control' AS companion_source,companion_id,companion_time,
       'Admin grant followed by observed administrative operation' AS description
FROM matches WHERE rn=1;
