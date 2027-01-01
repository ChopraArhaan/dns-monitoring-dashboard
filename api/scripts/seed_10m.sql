-- SPDX-License-Identifier: Apache-2.0
-- Generate 10,000,000 realistic synthetic dns_events rows inside an isolated CI PostgreSQL 16 DB.
-- Creates explicit daily partitions for the past 7 days so partition pruning is genuinely tested.
\timing on
SET synchronous_commit = off;
SET maintenance_work_mem = '512MB';
SET work_mem = '64MB';

DO $$
DECLARE
    d DATE;
    pname TEXT;
BEGIN
    FOR i IN -8..2 LOOP
        d := CURRENT_DATE + i;
        pname := format('dns_events_%s', to_char(d, 'YYYY_MM_DD'));
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS %I PARTITION OF dns_events FOR VALUES FROM (%L) TO (%L)',
            pname,
            d::timestamptz,
            (d + 1)::timestamptz
        );
    END LOOP;
END $$;

-- Insert 10M rows in 5 chunks of 2M to keep peak RAM bounded on GitHub Actions runners
DO $$
DECLARE
    chunk INT;
    base_id BIGINT;
BEGIN
    FOR chunk IN 0..4 LOOP
        base_id := chunk * 2000000;
        INSERT INTO dns_events (
            event_id, timestamp, client_ip, server_ip, qname, qname_raw, qname_norm,
            qtype, rcode, protocol, latency_ms, packet_size, status, sensor_id
        )
        SELECT
            'ev10m-' || (base_id + g)::text,
            NOW() - ((g % 604800)::double precision * INTERVAL '1 second'),
            '10.0.0.' || (1 + (g % 200))::text,
            '8.8.8.8',
            'host-' || (g % 5000)::text || '.example.test',
            'host-' || (g % 5000)::text || '.example.test',
            'host-' || (g % 5000)::text || '.example.test',
            CASE (g % 20)
                WHEN 0 THEN 'TXT'
                WHEN 1 THEN 'MX'
                WHEN 2 THEN 'SRV'
                WHEN 3 THEN 'AAAA'
                WHEN 4 THEN 'AAAA'
                ELSE 'A'
            END,
            CASE WHEN (g % 100) < 15 THEN 'NXDOMAIN' ELSE 'NOERROR' END,
            CASE WHEN (g % 10) = 0 THEN 'TCP' ELSE 'UDP' END,
            2.0 + ((g % 1480)::double precision / 10.0),
            64 + (g % 200),
            'paired',
            'sensor-' || (1 + (g % 4))::text
        FROM generate_series(1, 2000000) AS g;
        RAISE NOTICE 'Inserted chunk %/5 (total % rows)', chunk + 1, (chunk + 1) * 2000000;
    END LOOP;
END $$;

ANALYZE dns_events;

-- Exact row count & partition breakdown
SELECT count(*) AS exact_total_rows FROM dns_events;
SELECT c.relname AS partition_name, pg_size_pretty(pg_total_relation_size(c.oid)) AS size,
       c.reltuples::bigint AS approx_rows
FROM pg_inherits i
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_class p ON p.oid = i.inhparent
WHERE p.relname = 'dns_events'
ORDER BY c.relname;
