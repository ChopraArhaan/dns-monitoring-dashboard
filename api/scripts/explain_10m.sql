-- SPDX-License-Identifier: Apache-2.0
-- Reproducible EXPLAIN (ANALYZE, BUFFERS) benchmark script for 10M-row dns_events.
-- Run inside an isolated PostgreSQL 16 instance (NOT production!):
--   psql -U dns_user -d dns_monitor -f api/scripts/explain_10m.sql

-- 1. Check current table size and row estimate
SELECT pg_size_pretty(pg_total_relation_size('dns_events')) AS total_size,
       reltuples::bigint AS approx_rows
FROM pg_class WHERE relname = 'dns_events';

-- 2. Partition-pruned 24h search query plan
EXPLAIN (ANALYZE, BUFFERS)
SELECT event_id, timestamp, client_ip, qname_norm, qtype, rcode, latency_ms
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '24 hours'
  AND rcode = 'NXDOMAIN'
ORDER BY timestamp DESC
LIMIT 50;

-- 3. Client IP drill-down query plan (7 days)
EXPLAIN (ANALYZE, BUFFERS)
SELECT qname_norm, COUNT(*) AS cnt
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '7 days'
  AND client_ip = '10.0.0.10'
GROUP BY qname_norm
ORDER BY cnt DESC
LIMIT 20;
