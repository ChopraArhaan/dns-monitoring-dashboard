"""Issue #58: Leader election with fencing token for multi-replica DetectionWorker."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

DEFAULT_ADVISORY_LOCK_ID = 0x444E534D  # 'DNSM'


@dataclass
class LeaderStatus:
    """Observable leader-election status exposed to the API/UI."""

    instance_id: str
    is_leader: bool
    fencing_token: int
    acquired_at: float | None


class InMemoryLeaseLock:
    """Shared in-process advisory-lock stand-in for unit tests & single-node SQLite."""

    def __init__(self) -> None:
        self._mu = threading.Lock()
        self._holder: str | None = None
        self._token: int = 0

    def try_acquire(self, instance_id: str) -> tuple[bool, int]:
        with self._mu:
            if self._holder is None or self._holder == instance_id:
                if self._holder != instance_id:
                    self._token += 1
                self._holder = instance_id
                return True, self._token
            return False, self._token

    def release(self, instance_id: str) -> None:
        with self._mu:
            if self._holder == instance_id:
                self._holder = None

    def current_holder(self) -> tuple[str | None, int]:
        with self._mu:
            return self._holder, self._token


class LeaderElector:
    """Coordinates single active worker via PostgreSQL advisory lock (or test lease)."""

    def __init__(
        self,
        instance_id: str,
        *,
        lock_id: int = DEFAULT_ADVISORY_LOCK_ID,
        lease_lock: InMemoryLeaseLock | None = None,
    ) -> None:
        self.instance_id = instance_id
        self.lock_id = lock_id
        self._lease = lease_lock or InMemoryLeaseLock()
        self._is_leader = False
        self._fencing_token = 0
        self._acquired_at: float | None = None

    async def try_acquire(self, session: AsyncSession | None = None) -> bool:
        """Attempt non-blocking acquisition of the leader lock."""
        if session is not None:
            bind = session.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                res = await session.execute(
                    text("SELECT pg_try_advisory_lock(:id)"), {"id": self.lock_id}
                )
                won = bool(res.scalar_one())
                if won and not self._is_leader:
                    self._fencing_token += 1
                    self._acquired_at = time.time()
                self._is_leader = won
                return won

        won, tok = self._lease.try_acquire(self.instance_id)
        self._is_leader = won
        if won:
            self._fencing_token = tok
            if self._acquired_at is None:
                self._acquired_at = time.time()
        else:
            self._acquired_at = None
        return won

    async def release(self, session: AsyncSession | None = None) -> None:
        """Voluntarily release the leader lock (triggers automatic failover)."""
        if session is not None:
            bind = session.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                await session.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": self.lock_id})
        self._lease.release(self.instance_id)
        self._is_leader = False
        self._acquired_at = None

    def fence_check(self, observed_token: int) -> bool:
        """Return False if this replica is stale relative to a newer leader token."""
        return self._is_leader and self._fencing_token >= observed_token

    def status(self) -> LeaderStatus:
        return LeaderStatus(
            instance_id=self.instance_id,
            is_leader=self._is_leader,
            fencing_token=self._fencing_token,
            acquired_at=self._acquired_at,
        )
