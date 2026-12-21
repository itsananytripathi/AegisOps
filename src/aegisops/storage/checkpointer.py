"""Async-safe LangGraph checkpointer factory.

Unlike the upstream Google-Workspace-Agent `PostgresSaverCustom` (which called
synchronous methods inside `async def`), AegisOps uses `AsyncPostgresSaver`
for PostgreSQL and `MemorySaver` for local SQLite development/tests.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

logger = logging.getLogger(__name__)


def _normalize_postgres_dsn(database_url: str) -> str:
    """Convert SQLAlchemy psycopg URL to libpq/psycopg DSN expected by LangGraph."""
    return database_url.replace("postgresql+psycopg://", "postgresql://", 1)


@asynccontextmanager
async def create_checkpointer(database_url: str) -> AsyncIterator[Any]:
    """Yield an initialized async-safe LangGraph checkpointer."""
    if database_url.startswith("postgresql"):
        try:
            from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL checkpointer requires `aegisops[postgres]` installed"
            ) from exc

        dsn = _normalize_postgres_dsn(database_url)
        async with AsyncPostgresSaver.from_conn_string(dsn) as checkpointer:
            await checkpointer.setup()
            logger.info("Initialized AsyncPostgresSaver checkpointer")
            yield checkpointer
        return

    # Development / test fallback (workflow records and proposals remain durably stored in SQLite).
    from langgraph.checkpoint.memory import MemorySaver

    logger.debug("Using in-memory LangGraph checkpointer for non-PostgreSQL URL")
    yield MemorySaver()
