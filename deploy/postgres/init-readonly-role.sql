-- Provision a least-privilege read-only PostgreSQL role for NL query execution.
-- Only SELECT on whitelisted analytics tables is granted; secrets/config/auth tables are denied.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'dns_readonly') THEN
        CREATE ROLE dns_readonly NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM dns_readonly;
GRANT USAGE ON SCHEMA public TO dns_readonly;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM dns_readonly;
GRANT SELECT ON TABLE dns_events, alerts, incidents, devices TO dns_readonly;

ALTER ROLE dns_readonly SET default_transaction_read_only = on;
ALTER ROLE dns_readonly SET statement_timeout = '5000';
