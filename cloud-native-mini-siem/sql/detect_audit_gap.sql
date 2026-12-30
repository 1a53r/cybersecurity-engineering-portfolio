-- Audit configuration disabled followed by observed allowed gateway request.
-- This is a visibility risk; it does not establish that logs were lost.
WITH matches AS (
    SELECT
        a.tenant,a.event_id AS anchor_id,a.time_us AS anchor_time,
        a.target AS entity,b.event_id AS companion_id,b.time_us AS companion_time,
        ROW_NUMBER() OVER (PARTITION BY a.tenant,a.event_id ORDER BY b.time_us,b.event_id) rn
    FROM events a
    JOIN events b ON
        a.tenant=b.tenant AND a.target=b.target
        AND b.event_type='GATEWAY_REQUEST' AND b.outcome='success'
        AND b.time_us>a.time_us AND b.time_us<=a.time_us+1200000000
    WHERE a.event_type='AUDIT_STATE' AND a.state='disabled' AND a.outcome='success'
      AND NOT EXISTS (
          SELECT 1 FROM events r
          WHERE r.tenant=a.tenant AND r.target=a.target
            AND r.event_type='AUDIT_STATE' AND r.state='enabled' AND r.outcome='success'
            AND r.time_us>=a.time_us AND r.time_us<=b.time_us
      )
)
SELECT 'SQL-003' AS rule_id,'medium' AS severity,tenant,entity,
       'control' AS anchor_source,anchor_id,anchor_time,
       'gateway' AS companion_source,companion_id,companion_time,
       'Audit disabled configuration with observed allowed gateway request' AS description
FROM matches WHERE rn=1;
