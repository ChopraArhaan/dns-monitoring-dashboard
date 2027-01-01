-- SPDX-License-Identifier: Apache-2.0
-- Extended 10M-row EXPLAIN (ANALYZE, BUFFERS) suite including exact API search & overview queries.
\timing on

SELECT '=== TABLE & INDEX SIZES ===' AS section;
SELECT pg_size_pretty(pg_relation_size('dns_events')) AS heap_size,
       pg_size_pretty(pg_indexes_size('dns_events')) AS idx_size,
       pg_size_pretty(pg_total_relation_size('dns_events')) AS total_size;

SELECT '=== Q1: 24h NXDOMAIN search (ORDER BY timestamp DESC LIMIT 50) ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT event_id, timestamp, client_ip, qname_norm, qtype, rcode, latency_ms
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '24 hours'
  AND rcode = 'NXDOMAIN'
ORDER BY timestamp DESC
LIMIT 50;

SELECT '=== Q2: 24h NXDOMAIN subquery COUNT(*) (current search_events) ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT count(*) FROM (
    SELECT * FROM dns_events
    WHERE timestamp >= NOW() - INTERVAL '24 hours'
      AND rcode = 'NXDOMAIN'
) AS anon_1;

SELECT '=== Q3: 24h NXDOMAIN direct COUNT(id) ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT count(id)
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '24 hours'
  AND rcode = 'NXDOMAIN';

SELECT '=== Q4: 7d client_ip drill-down GROUP BY qname_norm ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT qname_norm, COUNT(*) AS cnt
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '7 days'
  AND client_ip = '10.0.0.10'
GROUP BY qname_norm
ORDER BY cnt DESC
LIMIT 20;

SELECT '=== Q5: 1h overview aggregates ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT count(id), count(DISTINCT client_ip), count(DISTINCT qname_norm)
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '1 hour';

SELECT '=== Q6: 24h client_ip search (ORDER BY timestamp DESC LIMIT 50) ===' AS section;
EXPLAIN (ANALYZE, BUFFERS)
SELECT event_id, timestamp, client_ip, qname_norm, qtype, rcode, latency_ms
FROM dns_events
WHERE timestamp >= NOW() - INTERVAL '24 hours'
  AND client_ip = '10.0.0.10'
ORDER BY timestamp DESC
LIMIT 50;
