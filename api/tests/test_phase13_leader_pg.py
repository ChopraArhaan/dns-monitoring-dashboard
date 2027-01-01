# SPDX-License-Identifier: Apache-2.0
"""Real PostgreSQL advisory-lock leader election & failover test (#83).

Runs against PostgreSQL in CI's `API (PostgreSQL Integration)` job; skips cleanly on SQLite.
"""

from __future__ import annotations

import os
import time

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.detection.leader import DEFAULT_ADVISORY_LOCK_ID, LeaderElector


@pytest.mark.asyncio
async def test_postgres_advisory_lock_single_leader_and_failover() -> None:
    """Two independent Postgres connections race on pg_try_advisory_lock with clean failover."""
    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url.startswith("postgresql"):
        pytest.skip("Requires PostgreSQL DATABASE_URL (runs in CI PostgreSQL job)")

    # Use a distinct lock ID for test isolation
    lock_id = DEFAULT_ADVISORY_LOCK_ID + 1300
    e1 = create_async_engine(db_url)
    e2 = create_async_engine(db_url)
    r1 = LeaderElector("replica-1", lock_id=lock_id)
    r2 = LeaderElector("replica-2", lock_id=lock_id)

    try:
        async with e1.connect() as conn1, e2.connect() as conn2:
            async with AsyncSession(bind=conn1) as s1, AsyncSession(bind=conn2) as s2:
                won1 = await r1.try_acquire(s1)
                won2 = await r2.try_acquire(s2)
                assert won1 is True
                assert won2 is False
                tok1 = r1.status().fencing_token
                assert r1.fence_check(tok1) is True
                assert r2.fence_check(tok1) is False

                t0 = time.perf_counter()
                await r1.release(s1)
                promoted = await r2.try_acquire(s2)
                failover_ms = (time.perf_counter() - t0) * 1000.0
                assert promoted is True
                assert failover_ms < 5000.0
                await r2.release(s2)
    finally:
        await e1.dispose()
        await e2.dispose()
