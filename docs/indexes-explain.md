# PostgreSQL Partitioning & Index Strategy (`docs/indexes-explain.md`)

## 1. Native Range Partitioning

`dns_events` is partitioned by `RANGE (timestamp)` into daily child partitions (`dns_events_YYYY_MM_DD`) plus a safety `dns_events_default` partition.

- **Partition creation:** `ensure_partitions(session, days_ahead=7)` pre-creates upcoming daily partitions.
- **Retention:** `enforce_retention(...)` drops expired `dns_events_YYYY_MM_DD` tables directly (`DROP TABLE IF EXISTS`), avoiding `VACUUM` overhead on high-volume deletes.

## 2. Indexes & Expected `EXPLAIN` Plans

| Index | Columns | Dashboard Query Pattern |
| :--- | :--- | :--- |
| `ix_dns_events_client_ts` | `(client_ip, timestamp)` | Per-client timeline & device profile queries |
| `ix_dns_events_qname_ts` | `(qname_norm, timestamp)` | Domain lookup history & passive-DNS pivoting |
| `ix_dns_events_rcode_ts` | `(rcode, timestamp)` | NXDOMAIN rate & failure spike queries |
| `ix_dns_events_qtype_ts` | `(qtype, timestamp)` | TXT / ANY / record-type distribution |
| `ix_dns_events_latency_ts` | `(latency_ms, timestamp)` | Latency-range filter queries in Search & Export |
| `ix_dns_events_qname_trgm` | `GIN (qname_norm gin_trgm_ops)` | SQL `LIKE` prefix/glob/substring domain search (`0004`) |

### Illustrative `EXPLAIN` Plans (PostgreSQL 16)

> **Note:** The plans below are **illustrative expected plans** based on PostgreSQL 16 range-partitioning and composite index definitions. Live `EXPLAIN (ANALYZE, BUFFERS)` output can be captured against a running Compose `postgres` container with `docker compose exec postgres psql -U dns_user -d dns_monitor -c "EXPLAIN (ANALYZE, BUFFERS) ..."`.

1. **Client activity over last 24h (`ix_dns_events_client_ts`):**
```sql
EXPLAIN SELECT id, qname_norm, rcode, timestamp
FROM dns_events
WHERE client_ip = '192.168.1.10'
  AND timestamp >= NOW() - INTERVAL '24 hours'
ORDER BY timestamp DESC LIMIT 100;
```
Expected plan: `Limit -> Append -> Index Scan Backward using ix_dns_events_client_ts` with **partition pruning** restricting scan to only the last 1–2 daily partitions.

2. **Domain investigation (`ix_dns_events_qname_ts`):**
```sql
EXPLAIN SELECT client_ip, rcode, answers, timestamp
FROM dns_events
WHERE qname_norm = 'example.com'
  AND timestamp >= NOW() - INTERVAL '7 days';
```
Expected plan: `Append -> Bitmap Index Scan on ix_dns_events_qname_ts` across the 7 pruned daily partitions.

3. **NXDOMAIN burst check (`ix_dns_events_rcode_ts`):**
```sql
EXPLAIN SELECT count(*)
FROM dns_events
WHERE rcode = 'NXDOMAIN'
  AND timestamp >= NOW() - INTERVAL '1 hour';
```
Expected plan: `Aggregate -> Append -> Index Only Scan using ix_dns_events_rcode_ts` on the current day's partition.
