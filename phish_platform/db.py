from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from .config import settings


@lru_cache
def engine() -> Engine:
    cfg = settings()
    return create_engine(cfg.database_url, pool_size=cfg.db_pool_size, max_overflow=5, pool_pre_ping=True,
                         pool_recycle=1800, connect_args={"connect_timeout": 10})


@lru_cache
def _factory() -> sessionmaker[Session]:
    return sessionmaker(engine(), expire_on_commit=False)


def new_session() -> Session:
    """A session for workers and commands. Use it as a context manager and commit explicitly."""
    return _factory()()


def get_db() -> Iterator[Session]:
    """One transaction per request: routes commit, and anything uncommitted is rolled back."""
    with new_session() as db:
        yield db
