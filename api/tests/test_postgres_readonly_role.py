"""PostgreSQL negative isolation test for the NL read-only role (issue #84).

CI applies ``deploy/postgres/init-readonly-role.sql`` after the Alembic
migrations in the ``api-postgres`` job and then runs this module with
``RUN_POSTGRES_READONLY_TEST=1``. Without that flag (e.g. the SQLite test
job) every test here is skipped.

The provisioned ``dns_readonly`` role is ``NOLOGIN``, so the tests connect
as the database owner from ``DATABASE_URL`` and ``SET ROLE dns_readonly``
before probing. That exercises the same table privileges an NL query
running under the role would get, without giving the role a password.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

import pytest
from psycopg import Connection, connect, errors, sql

READONLY_ROLE = "dns_readonly"

# Whitelisted analytics tables granted SELECT in init-readonly-role.sql.
ALLOWED_TABLES = ("dns_events", "alerts", "incidents", "devices")

# Auth/config/sensor tables the NL role must never be able to read.
DENIED_TABLES = ("users", "auth_sessions", "ai_config", "sensor_registrations")

WRITE_STATEMENTS = (
    # Explicit id/columns so the probe tests the table INSERT privilege
    # itself, not the SERIAL sequence or column defaults.
    "INSERT INTO dns_events (id, event_id, timestamp, client_ip, qname) "
    "VALUES (0, 'readonly-probe', now(), '127.0.0.1', 'example.com')",
    "UPDATE dns_events SET id = id",
    "DELETE FROM dns_events",
)

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_POSTGRES_READONLY_TEST") != "1",
    reason="requires CI PostgreSQL with deploy/postgres/init-readonly-role.sql applied",
)


def _postgres_dsn() -> str:
    """Return a psycopg DSN from DATABASE_URL, failing loudly if unusable."""
    database_url = os.environ.get("DATABASE_URL", "")
    dsn = database_url.replace("postgresql+asyncpg://", "postgresql://").replace(
        "postgres+asyncpg://", "postgres://"
    )
    if not dsn.startswith(("postgresql://", "postgres://")):
        pytest.fail(
            "RUN_POSTGRES_READONLY_TEST=1 requires a PostgreSQL DATABASE_URL, "
            f"got {database_url!r}"
        )
    return dsn


@pytest.fixture
def owner_connection() -> Iterator[Connection[tuple[Any, ...]]]:
    """Connect as the database owner (autocommit so each probe is isolated)."""
    with connect(_postgres_dsn(), autocommit=True) as conn:
        yield conn


@pytest.fixture
def readonly_connection(
    owner_connection: Connection[tuple[Any, ...]],
) -> Iterator[Connection[tuple[Any, ...]]]:
    """Switch the owner session to the NOLOGIN read-only role via SET ROLE."""
    with owner_connection.cursor() as cur:
        cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(READONLY_ROLE)))
        cur.execute("SELECT current_user")
        row = cur.fetchone()
    assert row is not None and row[0] == READONLY_ROLE
    yield owner_connection


def test_readonly_role_is_nologin_with_readonly_defaults(
    owner_connection: Connection[tuple[Any, ...]],
) -> None:
    """The role cannot log in directly and defaults to read-only transactions."""
    with owner_connection.cursor() as cur:
        cur.execute(
            "SELECT rolcanlogin, rolsuper FROM pg_catalog.pg_roles WHERE rolname = %s",
            (READONLY_ROLE,),
        )
        role_row = cur.fetchone()
        assert role_row is not None, (
            f"role {READONLY_ROLE!r} missing; apply "
            "deploy/postgres/init-readonly-role.sql before running this test"
        )
        assert role_row == (False, False)

        # ALTER ROLE ... SET settings live in pg_db_role_setting; SET ROLE does
        # not apply them, so verify the stored defaults directly.
        cur.execute(
            "SELECT setconfig FROM pg_catalog.pg_db_role_setting AS s "
            "JOIN pg_catalog.pg_roles AS r ON r.oid = s.setrole "
            "WHERE r.rolname = %s AND s.setdatabase = 0",
            (READONLY_ROLE,),
        )
        config_row = cur.fetchone()
    assert config_row is not None
    settings = dict(setting.split("=", 1) for setting in config_row[0])
    assert settings.get("default_transaction_read_only") == "on"
    assert settings.get("statement_timeout") == "5000"


@pytest.mark.parametrize("table", ALLOWED_TABLES)
def test_readonly_role_can_select_allowed_analytics_tables(
    readonly_connection: Connection[tuple[Any, ...]], table: str
) -> None:
    """Positive control: whitelisted analytics tables stay readable."""
    with readonly_connection.cursor() as cur:
        cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table)))
        row = cur.fetchone()
    assert row is not None and row[0] >= 0


@pytest.mark.parametrize("table", DENIED_TABLES)
def test_readonly_role_cannot_select_sensitive_tables(
    readonly_connection: Connection[tuple[Any, ...]], table: str
) -> None:
    """SELECT on auth/config/sensor tables is denied (SQLSTATE 42501)."""
    with readonly_connection.cursor() as cur, pytest.raises(errors.InsufficientPrivilege):
        cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table)))


@pytest.mark.parametrize("statement", WRITE_STATEMENTS)
def test_readonly_role_cannot_write(
    readonly_connection: Connection[tuple[Any, ...]], statement: str
) -> None:
    """INSERT/UPDATE/DELETE are denied even on a readable table (42501)."""
    with readonly_connection.cursor() as cur, pytest.raises(errors.InsufficientPrivilege):
        cur.execute(statement)
