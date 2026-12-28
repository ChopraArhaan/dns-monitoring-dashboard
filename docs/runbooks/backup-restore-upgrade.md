# Backup, Restore & Upgrade Runbooks

## PostgreSQL Backup (`pg_dump`)
```bash
pg_dump -Fc -h localhost -U dns_user -d dns_monitor -f dns_monitor_$(date +%F).dump
```
For RPO < 5 minutes, enable WAL archiving / PITR using `archive_mode = on` or your managed Postgres service.

## Restore Procedure
```bash
createdb -h localhost -U dns_user dns_monitor_restore
pg_restore -h localhost -U dns_user -d dns_monitor_restore --no-owner dns_monitor_YYYY-MM-DD.dump
```
Start the API pointing at the restored DB, verify `GET /health` returns `"database": "connected"`, and confirm `SELECT count(*) FROM dns_events;` matches pre-backup count.

## Schema Upgrade Procedure
```bash
cd api
alembic current
alembic upgrade head
```
Always take a `pg_dump` backup before running migrations in production. Downgrades are supported one revision at a time via `alembic downgrade -1`.
